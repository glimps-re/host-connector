//go:build linux

package main

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/glimps-re/htmltopdf/pkg/htmltopdf"
)

//go:embed fonts/*.ttf
var fontFiles embed.FS

// reportFonts maps each embedded font file to its family. 'Segoe UI' and Arial,
// asked first by the template, are absent: sans-serif resolves to Liberation Sans,
// metric-compatible with Arial, and DejaVu Sans draws what Liberation lacks.
var reportFonts = []struct{ file, family string }{
	{"fonts/LiberationSans-Regular.ttf", "Liberation Sans"},
	{"fonts/LiberationSans-Bold.ttf", "Liberation Sans"},
	{"fonts/LiberationSans-Italic.ttf", "Liberation Sans"},
	{"fonts/LiberationSans-BoldItalic.ttf", "Liberation Sans"},
	{"fonts/DejaVuSans.ttf", "DejaVu Sans"},
	{"fonts/DejaVuSans-Bold.ttf", "DejaVu Sans"},
}

// The paper and scale Chrome used for PrintToPDF (8.27x11.69 in, scale 0.9), and
// limits lowered from htmltopdf.DefaultLimits, never raised: the data is hostile.
const (
	pageWidthPx  = 794.56
	pageHeightPx = 1122.56
	pageScale    = 0.9

	// maxReportPDF caps the PDF of a report, kept in memory (worst case 0.9 MiB).
	maxReportPDF = 64 << 20
	// Worst case measured: ≤ 15 000 boxes, ≤ 50 styles, ≤ 2 M work units.
	maxReportBoxes  = 60_000
	maxReportStyles = 2_000
	maxReportWork   = 20_000_000
	// renderTimeout bounds one rendering (worst case ~1 s on an idle machine).
	renderTimeout = 60 * time.Second
	// abandonGrace is what a render gets after its ctx ends before it is
	// abandoned and render returns: a template that writes output stops at its
	// next 32 KiB flush, a few ms. One that returns later is only reported after
	// abandonReportDelay.
	abandonGrace = 50 * time.Millisecond
	// abandonReportDelay is how long an abandoned render may still take to return
	// before it is reported as a template that did not stop: under load a normal
	// template cut by its ctx can return after abandonGrace, and must not make the
	// operator fix a sound template.
	abandonReportDelay = 2 * time.Second
	// maxConcurrentRenders bounds the renderings running at the same time:
	// Limits bound the memory of one, GenerateReport may be called concurrently.
	maxConcurrentRenders = 2
)

// The log messages of an abandoned render, shared with the tests.
const (
	msgTemplateDidNotStop = "report template did not stop at the end of its time, render abandoned: it keeps a render slot until it returns; while every slot is held, PDF reports fall back to JSON. Fix the template"
	msgSlotFreeAgain      = "an abandoned report template returned, its render slot is free again"
)

// pageCSS reproduces the PrintToPDF margins (1/0.3/1.3/0.3 in, floored to px by
// Chrome) and its footer template; values measured against Chrome.
// Chrome never printed the footer background: TLP:AMBER stays yellow on white.
const pageCSS = `@page {
	margin: 96px 28px 124px 28px;
	@bottom-left { content: "TLP:AMBER"; color: #FFC000; font-family: "DejaVu Sans"; font-weight: bold; font-size: 10px; vertical-align: bottom; padding: 0 0 33.5px 2px; }
	@bottom-right { content: "Page " counter(page) " of " counter(pages); font-family: "DejaVu Sans"; font-weight: bold; font-size: 10px; vertical-align: bottom; padding: 0 1.9px 33.5px 0; }
}`

const pdfMagic = "%PDF-"

// renderSlots holds one token per rendering running, abandoned ones included.
var renderSlots = make(chan struct{}, maxConcurrentRenders)

// abandonedRenders counts the renders abandoned at the end of their ctx whose
// template has not returned: html/template cannot be interrupted, so each keeps
// its slot of renderSlots until then. Process-wide like renderSlots.
var abandonedRenders atomic.Int32

// errRendererWedged is what render returns, at once, when every render slot is
// held by a render abandoned at the end of its ctx whose template has not
// returned yet: PDF reports fail fast and fall back to JSON until one returns.
var errRendererWedged = errors.New("every report render slot is held by a template that did not stop")

// renderer renders the report template to PDF. It is safe for concurrent use.
type renderer struct {
	conv    *htmltopdf.Converter
	logger  *slog.Logger
	console *slog.Logger
}

type renderOutcome struct {
	res *htmltopdf.Result
	err error
}

// reportOptions returns the page, fonts and limits of the report PDF.
func reportOptions() (htmltopdf.Options, error) {
	fonts := make([]htmltopdf.Font, 0, len(reportFonts))
	for _, f := range reportFonts {
		data, err := fs.ReadFile(fontFiles, f.file)
		if err != nil {
			return htmltopdf.Options{}, fmt.Errorf("reading the embedded font %s: %w", f.file, err)
		}
		fonts = append(fonts, htmltopdf.Font{Data: data, Family: f.family})
	}
	return htmltopdf.Options{
		Fonts:    fonts,
		Generic:  htmltopdf.GenericFamilies{SansSerif: "Liberation Sans"},
		Fallback: []string{"DejaVu Sans"},
		ExtraCSS: pageCSS,
		Scale:    pageScale,
		PageSize: htmltopdf.PageSize{Width: pageWidthPx, Height: pageHeightPx},
		// The zero fields keep DefaultLimits: MaxPages (500) leaves no room above the
		// worst case (366), and the CSS limits bound the operator template, not the
		// depositor data.
		Limits: htmltopdf.Limits{
			MaxOutputBytes: maxReportPDF,
			MaxBoxes:       maxReportBoxes,
			MaxStyles:      maxReportStyles,
			MaxWork:        maxReportWork,
			Timeout:        renderTimeout,
		},
	}, nil
}

// newRenderer builds the converter and proves it renders a PDF; any error
// refuses the start.
func newRenderer(ctx context.Context, logger, console *slog.Logger) (*renderer, error) {
	opts, err := reportOptions()
	if err != nil {
		return nil, err
	}
	conv, err := htmltopdf.New(opts)
	if err != nil {
		return nil, fmt.Errorf("building the PDF converter: %w", err)
	}
	r := &renderer{conv: conv, logger: logger, console: console}
	if err := r.selfTest(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

// render executes t with data and writes the PDF to dst, once a render slot is
// free. It returns at the latest shortly after ctx ends, even when t does not:
// that render is abandoned and keeps its slot until t returns, so at most
// cap(renderSlots) abandoned templates run in the process. On error dst must be
// dropped by the caller: an abandoned render may still write to it. The error
// wraps the htmltopdf one (ErrLimit, *LimitError, context errors), ctx.Err()
// for an abandoned render, or errRendererWedged.
func (r *renderer) render(ctx context.Context, t *template.Template, data any, dst io.Writer) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("rendering the report PDF: %w", err)
	}
	// Checked before the wait: a slot held by a template that never returns would
	// make every report wait its whole report_timeout.
	if int(abandonedRenders.Load()) >= cap(renderSlots) {
		return errRendererWedged
	}
	select {
	case renderSlots <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("waiting for a render slot: %w", ctx.Err())
	}
	start := time.Now()
	done := make(chan renderOutcome, 1)
	returned := make(chan struct{})
	go func() {
		res, err := r.conv.RenderTemplate(ctx, t, data, dst)
		<-renderSlots
		done <- renderOutcome{res: res, err: err}
		close(returned)
	}()
	out, finished := awaitRender(ctx, done)
	if !finished {
		// Counted until watchAbandoned sees the template return, a little after its
		// slot is freed: a render in that window may fail as wedged.
		abandonedRenders.Add(1)
		go r.watchAbandoned(ctx, t.Name(), start, returned)
		return fmt.Errorf("report template %q did not stop, render abandoned: %w", t.Name(), ctx.Err())
	}
	r.logWarnings(ctx, out.res)
	if out.err != nil {
		if le, ok := errors.AsType[*htmltopdf.LimitError](out.err); ok {
			r.logger.WarnContext(ctx, "the report PDF exceeds a limit", slog.String("limit", string(le.Limit)), slog.Int64("max", le.Max))
		}
		return fmt.Errorf("rendering the report PDF: %w", out.err)
	}
	r.logger.DebugContext(ctx, "report PDF rendered", slog.Int("pages", out.res.Pages), slog.Int64("bytes", out.res.Bytes), slog.Duration("duration", time.Since(start)))
	return nil
}

// awaitRender waits for the render, and once ctx ends for abandonGrace more;
// finished is false when the render is still running then.
func awaitRender(ctx context.Context, done <-chan renderOutcome) (out renderOutcome, finished bool) {
	select {
	case out = <-done:
		return out, true
	case <-ctx.Done():
	}
	grace := time.NewTimer(abandonGrace)
	defer grace.Stop()
	select {
	case out = <-done:
		return out, true
	case <-grace.C:
		select {
		case out = <-done:
			return out, true
		default:
			return renderOutcome{}, false
		}
	}
}

// watchAbandoned waits for an abandoned render to return. It reports the
// template only when it has not returned after abandonReportDelay, then tells
// when its slot is free. It may outlive the plugin's run: it uses only r, whose
// fields never change, never the plugin's that a later Init replaces.
func (r *renderer) watchAbandoned(ctx context.Context, name string, start time.Time, returned <-chan struct{}) {
	defer abandonedRenders.Add(-1)
	report := time.NewTimer(abandonReportDelay)
	defer report.Stop()
	select {
	case <-returned:
		return
	case <-report.C:
	}
	held := slog.Int("abandoned_renders", int(abandonedRenders.Load()))
	r.logger.ErrorContext(ctx, msgTemplateDidNotStop, slog.String("template", name), held)
	r.console.ErrorContext(ctx, msgTemplateDidNotStop, slog.String("template", name), held)
	<-returned
	r.logger.InfoContext(ctx, msgSlotFreeAgain, slog.String("template", name), slog.Duration("duration", time.Since(start)))
}

// logWarnings logs what the converter dropped or replaced. The details are
// hostile text, already sanitised and cut to 80 bytes by htmltopdf.
func (r *renderer) logWarnings(ctx context.Context, res *htmltopdf.Result) {
	if res == nil {
		return
	}
	for _, w := range res.Warnings {
		r.logger.DebugContext(ctx, "report PDF warning", slog.String("code", string(w.Code)), slog.String("detail", w.Detail), slog.Int("count", w.Count))
	}
	if res.WarningsDropped > 0 {
		r.logger.DebugContext(ctx, "report PDF warnings dropped", slog.Int("count", res.WarningsDropped))
	}
}

// selfTest renders an empty page and checks the result is a one-page PDF.
func (r *renderer) selfTest(ctx context.Context) error {
	var buf bytes.Buffer
	res, err := r.conv.Render(ctx, strings.NewReader("<html><body></body></html>"), &buf)
	if err != nil {
		return fmt.Errorf("PDF converter self-test: %w", err)
	}
	if res.Pages != 1 || !bytes.HasPrefix(buf.Bytes(), []byte(pdfMagic)) {
		return fmt.Errorf("PDF converter self-test: got %d pages and a document starting with %q, want 1 page of PDF", res.Pages, buf.Bytes()[:min(buf.Len(), len(pdfMagic))])
	}
	return nil
}
