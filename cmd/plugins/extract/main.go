//go:build linux

// Package main implements an archive extraction plugin using 7-Zip.
//
// Extracts archives with configurable limits to prevent extraction bombs.
// Supports password-protected archives and automatically removes dangerous symlinks.
package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

// SevenZipExtractPlugin provides archive extraction via 7-Zip.
type SevenZipExtractPlugin struct {
	sze           *sevenZipExtract
	bin           *binary
	logger        *slog.Logger
	consoleLogger *slog.Logger

	// baseCtx is the parent of every extraction: Interrupt and Close cancel it,
	// which kills the 7-Zip running, with its process group.
	baseCtx    context.Context
	cancelBase context.CancelFunc
}

// Config defines the extraction behavior. The extraction limits are the global
// ones: the core passes them at each extraction, a member being bounded only by what
// is left of recursive_extract_max_size (max_file_size bounds only what is submitted
// for analysis) and the files by recursive_extract_max_files.
type Config struct {
	DefaultPasswords []string `mapstructure:"default_passwords,omitempty"` // Default passwords for encrypted archives
	SevenZipPath     string   `mapstructure:"seven_zip_path,omitempty"`
}

var (
	_ plugins.Plugin      = &SevenZipExtractPlugin{}
	_ plugins.Validator   = &SevenZipExtractPlugin{}
	_ plugins.Interrupter = &SevenZipExtractPlugin{}

	// HCPlugin is the exported plugin instance.
	HCPlugin SevenZipExtractPlugin

	// SevenZip is the embedded 7-Zip binary.
	//
	//go:embed 7zzs
	SevenZip []byte
)

func (p *SevenZipExtractPlugin) GetDefaultConfig() (config any) {
	config = &Config{DefaultPasswords: []string{"infected"}}
	return
}

// Validate checks the configuration like Init does, without any effect: the
// 7-Zip binary is deployed or checked, declared and
// run in the scratch directory of the validation, which leaves the running
// plugin and its binary alone.
func (p *SevenZipExtractPlugin) Validate(rawConfig any, vc plugins.ValidationContext) error {
	config, ok := rawConfig.(*Config)
	if !ok {
		return errors.New("error bad config passed")
	}
	bin, err := prepareBinary(config.SevenZipPath, vc, extractorConfig{DefaultPasswords: config.DefaultPasswords}, vc.GetLogger())
	if err != nil {
		return err
	}
	if rmErr := bin.remove(); rmErr != nil {
		vc.GetLogger().Warn("cannot remove the 7-Zip deployed to validate", slog.String("error", rmErr.Error()))
	}
	return nil
}

// Init sets up the extraction engine and registers callbacks.
func (p *SevenZipExtractPlugin) Init(rawConfig any, hcc plugins.HCContext) (err error) {
	p.logger = hcc.GetLogger().With(slog.String("plugin", "7z"))
	p.consoleLogger = hcc.GetConsoleLogger()

	config, ok := rawConfig.(*Config)
	if !ok {
		return errors.New("error bad config passed")
	}

	econf := extractorConfig{DefaultPasswords: config.DefaultPasswords}
	bin, err := prepareBinary(config.SevenZipPath, hcc, econf, p.logger)
	if err != nil {
		return err
	}
	if p.bin != nil {
		if rmErr := p.bin.remove(); rmErr != nil {
			p.logger.Warn("cannot remove the 7-Zip of a previous Init", slog.String("error", rmErr.Error()))
		}
	}
	p.sze = &sevenZipExtract{config: econf, sevenZipPath: bin.path, logger: p.logger, workDir: hcc.GetWorkDir()}
	p.bin = bin
	if p.cancelBase != nil {
		p.cancelBase()
	}
	p.baseCtx, p.cancelBase = context.WithCancel(context.Background())

	hcc.SetExtractFile(p.ExtractFile)
	p.logger.Info("plugin initialized",
		slog.String("default_passwords", strings.Join(config.DefaultPasswords, ", ")),
		slog.String("seven_zip_path", config.SevenZipPath),
	)
	p.consoleLogger.Info(fmt.Sprintf("extract plugin initialized, default_passwords: %s, seven_zip_path: %s",
		strings.Join(config.DefaultPasswords, ", "), config.SevenZipPath,
	))
	return
}

// ExtractFile extracts archive contents to outputDir within the strictest of
// the plugin's keys and limits. Every failure of 7z is classified: see the
// errors wrapped by the returned error.
func (p *SevenZipExtractPlugin) ExtractFile(archiveLocation, outputDir string, limits plugins.ExtractLimits) (extraction plugins.Extraction, err error) {
	p.consoleLogger.Debug(fmt.Sprintf("start extraction of %s with 7z", archiveLocation))

	parent := p.baseCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, szExtractTimeout)
	defer cancel()
	kind, f, size, err := sniffContent(archiveLocation)
	if err != nil {
		return plugins.Extraction{}, err
	}
	switch kind {
	case kindLZ4:
		defer p.closeSniffed(f)
		return p.extractLZ4(ctx, f, size, archiveLocation, outputDir, limits)
	case kindStreamVMDK:
		defer p.closeSniffed(f)
		return p.extractStreamVMDK(ctx, f, size, archiveLocation, outputDir, limits)
	}
	p.closeSniffed(f)
	if limits.NamesOnly {
		return p.namesOnly(ctx, archiveLocation, limits)
	}
	return p.sevenZip(ctx, archiveLocation, archiveLocation, outputDir, limits)
}

// sevenZip checks (limits.CheckOnly) or extracts with 7z the archive at path,
// reported as archiveLocation: the file the core gave, which path stands for
// when the plugin converted it first.
func (p *SevenZipExtractPlugin) sevenZip(ctx context.Context, path, archiveLocation, outputDir string, limits plugins.ExtractLimits) (extraction plugins.Extraction, err error) {
	if limits.CheckOnly {
		return p.checkOnly(ctx, path, archiveLocation, limits)
	}
	result, err := p.sze.extract(ctx, path, outputDir, nil, limits)
	if err != nil {
		return plugins.Extraction{}, classifyFailure(err)
	}

	for _, ep := range result.extractedFiles {
		extraction.Files = append(extraction.Files, ep.Path)
		if ep.Size > 0 {
			extraction.Size += uint64(ep.Size)
		}
	}
	extraction.Skipped = result.skipped.entries
	extraction.SkippedCount = result.skipped.count
	extraction.Links, extraction.LinksCount = linksOf(outputDir, result.symlinkFiles)
	if len(result.anomalies) > 0 {
		return p.anomalyOf(archiveLocation, result, extraction)
	}
	return extraction, nil
}

// contentKind is the reader a file is given to, from its first bytes.
type contentKind int

const (
	kindSevenZip contentKind = iota
	kindLZ4
	kindStreamVMDK
)

// sniffHeadSize is how many bytes sniffContent reads.
const sniffHeadSize = 512

// sniffContent reads the first bytes of the file at path (the core's link to the
// verified descriptor: followed) and tells its reader. A failure to read is a
// plain error (the host's: retried).
func sniffContent(path string) (kind contentKind, f *os.File, size int64, err error) {
	// O_NONBLOCK: a FIFO put in place of the file must not hang the open.
	f, err = os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return kindSevenZip, nil, 0, fmt.Errorf("cannot open the archive: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		return kindSevenZip, nil, 0, errors.Join(fmt.Errorf("cannot read the archive: %w", err), f.Close())
	}
	if !fi.Mode().IsRegular() {
		return kindSevenZip, f, fi.Size(), nil
	}
	var buf [sniffHeadSize]byte
	head := buf[:min(fi.Size(), sniffHeadSize)]
	if n, err := f.ReadAt(head, 0); n < len(head) {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return kindSevenZip, nil, 0, errors.Join(fmt.Errorf("cannot read the archive: %w", err), f.Close())
	}
	switch {
	case isLZ4(head):
		return kindLZ4, f, fi.Size(), nil
	case isStreamVMDK(head):
		return kindStreamVMDK, f, fi.Size(), nil
	}
	return kindSevenZip, f, fi.Size(), nil
}

// closeSniffed closes the file sniffContent opened.
func (p *SevenZipExtractPlugin) closeSniffed(f *os.File) {
	if err := f.Close(); err != nil {
		p.logger.Warn("cannot close the archive", slog.String("error", err.Error()))
	}
}

// hostSource reads a file while ctx is live, and keeps the first failure of
// the host, to tell it apart from damage found by a decoder. It is not safe
// for concurrent use: err is written by the reads without a lock.
type hostSource struct {
	ctx context.Context
	r   io.ReaderAt
	err error
}

func (s *hostSource) ReadAt(p []byte, off int64) (int, error) {
	if err := s.ctx.Err(); err != nil {
		s.fail(err)
		return 0, err
	}
	n, err := s.r.ReadAt(p, off)
	if err != nil && !errors.Is(err, io.EOF) {
		s.fail(err)
	}
	return n, err
}

func (s *hostSource) fail(err error) {
	if s.err == nil {
		s.err = err
	}
}

// readerAnomaly is the failure of a file that a reader of the plugin (not 7z)
// found damaged, err wrapping plugins.ErrArchiveAnomaly: joined to
// plugins.ErrEncryptionPossible unless the format has no encryption, and an
// extract-error entry for the report.
func (p *SevenZipExtractPlugin) readerAnomaly(archiveLocation string, err error, encryptionExcluded bool) (plugins.Extraction, error) {
	p.logger.Error("extraction anomaly", slog.String("archive", sanitizeOutput(archiveLocation)), slog.String("anomalies", sanitizeOutput(err.Error())), slog.Bool("encryption_excluded", encryptionExcluded))
	if !encryptionExcluded && !errors.Is(err, plugins.ErrEncryptionPossible) {
		err = errors.Join(err, plugins.ErrEncryptionPossible)
	}
	return plugins.Extraction{
		Skipped:      []datamodel.NotAnalyzedFile{{FileName: truncateName(filepath.Base(archiveLocation)), Reason: datamodel.NotAnalyzedExtractError}},
		SkippedCount: 1,
	}, err
}

// readerOutcome is the answer to a file a reader of the plugin (not 7z) gave
// up on or finished, from err: nil, overBudget (skippedName left out as
// extract-limit, no error), damaged (readerAnomaly) or a failure of the host,
// as is.
func (p *SevenZipExtractPlugin) readerOutcome(archiveLocation, skippedName string, overBudget error, encryptionExcluded bool, err error) (plugins.Extraction, error) {
	switch {
	case err == nil:
		return plugins.Extraction{}, nil
	case errors.Is(err, overBudget):
		return plugins.Extraction{
			Skipped:      []datamodel.NotAnalyzedFile{{FileName: skippedName, Reason: datamodel.NotAnalyzedExtractLimit}},
			SkippedCount: 1,
		}, nil
	case errors.Is(err, plugins.ErrArchiveAnomaly):
		return p.readerAnomaly(archiveLocation, err, encryptionExcluded)
	}
	return plugins.Extraction{}, err
}

// Interrupt kills the 7-Zip commands running: their extractions return an error
// at once. It makes the plugin unable to extract until its next Init.
func (p *SevenZipExtractPlugin) Interrupt() {
	if p.cancelBase != nil {
		p.cancelBase()
	}
}

// Close interrupts the extractions running and removes the 7-Zip binary
// deployed by Init, if any; calling it again has no effect.
func (p *SevenZipExtractPlugin) Close(_ context.Context) error {
	p.Interrupt()
	if p.bin == nil {
		return nil
	}
	return p.bin.remove()
}

func main() {}

// classifyFailure wraps the failures of an extraction that the scanner tells
// apart: a password no one knows is plugins.ErrEncrypted, and what 7z found
// damaged or inconsistent in the archive is plugins.ErrArchiveAnomaly, with
// plugins.ErrEncryptionPossible since nothing proves that no encrypted content is
// hidden by the damage. Whether a failure that came with a timeout or a
// cancellation is retried is the scanner's to decide.
func classifyFailure(err error) error {
	switch {
	case errors.Is(err, ErrInvalidPassword):
		return fmt.Errorf("%w: %w", plugins.ErrEncrypted, err)
	case errors.Is(err, plugins.ErrArchiveAnomaly):
		if errors.Is(err, plugins.ErrEncryptionPossible) {
			return err
		}
		return errors.Join(err, plugins.ErrEncryptionPossible)
	case errors.Is(err, errSevenZipRecoverable), errors.Is(err, errBadListing), errors.Is(err, errEncryptionHint), errors.Is(err, errSevenZipOutputTooLarge):
		return fmt.Errorf("%w: %w: %w", plugins.ErrArchiveAnomaly, plugins.ErrEncryptionPossible, err)
	}
	return err
}

// anomalyOf is the failure of an archive that 7z found damaged or inconsistent: an
// error wrapping plugins.ErrArchiveAnomaly, with plugins.ErrEncryptionPossible
// unless it was proven that no encrypted content is hidden, and an extract-error
// entry for the report.
func (p *SevenZipExtractPlugin) anomalyOf(archiveLocation string, result extractResult, extraction plugins.Extraction) (plugins.Extraction, error) {
	p.logger.Error("extraction anomaly", slog.String("archive", sanitizeOutput(archiveLocation)), slog.String("anomalies", sanitizeOutput(strings.Join(result.anomalies, "; "))), slog.Bool("encryption_excluded", result.encryptionExcluded))
	extraction.Skipped = append([]datamodel.NotAnalyzedFile{{FileName: truncateName(filepath.Base(archiveLocation)), Reason: datamodel.NotAnalyzedExtractError}}, extraction.Skipped...)
	if len(extraction.Skipped) > datamodel.MaxListedSubfiles {
		extraction.Skipped = extraction.Skipped[:datamodel.MaxListedSubfiles]
	}
	extraction.SkippedCount++
	err := fmt.Errorf("%w: %s", plugins.ErrArchiveAnomaly, sanitizeOutput(strings.Join(result.anomalies, "; ")))
	if !result.encryptionExcluded {
		err = errors.Join(err, plugins.ErrEncryptionPossible)
	}
	return extraction, err
}

// namesOnly gives the names of the files of the archive, or says that they are
// not known (see sevenZipExtract.namesOnly).
func (p *SevenZipExtractPlugin) namesOnly(ctx context.Context, archiveLocation string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	names, ok, err := p.sze.namesOnly(ctx, archiveLocation, limits.MaxFiles)
	switch {
	case err != nil:
		return plugins.Extraction{}, classifyFailure(err)
	case !ok:
		return plugins.Extraction{}, nil
	}
	return plugins.Extraction{Names: names}, nil
}

// checkOnly checks the archive at path, reported as archiveLocation, without
// extracting anything: what 7z lists and what it finds testing every member.
func (p *SevenZipExtractPlugin) checkOnly(ctx context.Context, path, archiveLocation string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	result, err := p.sze.checkOnly(ctx, path, limits)
	if err != nil {
		return plugins.Extraction{}, classifyFailure(err)
	}
	if len(result.anomalies) > 0 {
		return p.anomalyOf(archiveLocation, result, plugins.Extraction{})
	}
	if result.overBudget {
		return overBudgetExtraction(result), nil
	}
	return plugins.Extraction{}, nil
}

// overBudgetExtraction gives back every member of a listing over the budget as
// skipped, the ones within it included: the check tested none of them. The list
// is capped at datamodel.MaxListedSubfiles, the count is exact.
func overBudgetExtraction(result extractResult) plugins.Extraction {
	skipped := make([]datamodel.NotAnalyzedFile, 0, min(len(result.withinBudget)+len(result.skipped.entries), datamodel.MaxListedSubfiles))
	for _, name := range result.withinBudget {
		if len(skipped) == datamodel.MaxListedSubfiles {
			break
		}
		skipped = append(skipped, datamodel.NotAnalyzedFile{FileName: truncateName(name), Reason: datamodel.NotAnalyzedExtractLimit})
	}
	for _, f := range result.skipped.entries {
		if len(skipped) == datamodel.MaxListedSubfiles {
			break
		}
		skipped = append(skipped, f)
	}
	count := datamodel.AddCount(len(result.withinBudget), result.skipped.count)
	return plugins.Extraction{Skipped: skipped, SkippedCount: count}
}

// linksOf lists the links of an archive, named relative to the output folder
// with "/" separators: within datamodel.MaxListedSubfiles entries, names cut to
// datamodel.MaxListedNameLen, with their exact count. A path that is not under
// the output folder keeps its base name only.
func linksOf(outputDir string, paths []string) ([]datamodel.NotAnalyzedFile, int) {
	if len(paths) == 0 {
		return nil, 0
	}
	links := make([]datamodel.NotAnalyzedFile, 0, min(len(paths), datamodel.MaxListedSubfiles))
	for _, p := range paths[:min(len(paths), datamodel.MaxListedSubfiles)] {
		links = append(links, datamodel.NotAnalyzedFile{FileName: truncateName(linkRelName(outputDir, p)), Reason: datamodel.NotAnalyzedSymlink})
	}
	return links, len(paths)
}

// linkRelName is the name of a link in the archive. The links 7z refused are named
// by its messages, relative already; the ones found on disk are absolute.
func linkRelName(outputDir, p string) string {
	if !filepath.IsAbs(p) {
		// Only shown, never used as a path: a traversal 7z refused is evidence
		// for the analyst, kept whole.
		return filepath.ToSlash(p)
	}
	rel, err := filepath.Rel(outputDir, p)
	if err != nil || !filepath.IsLocal(rel) {
		return filepath.Base(p)
	}
	return filepath.ToSlash(rel)
}
