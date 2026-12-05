// Package main is a report plugin for the e2e tests whose generator blocks
// until its context ends: it stands for a generator that outlasts a stop.
package main

import (
	"context"
	"iter"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

type slowReport struct{}

// HCPlugin is the exported plugin instance.
var HCPlugin slowReport

var _ plugins.Plugin = &slowReport{}

func (slowReport) GetDefaultConfig() any { return new(struct{}) }

func (slowReport) Init(_ any, hcc plugins.HCContext) error {
	hcc.RegisterGenerateReport(generate)
	return nil
}

func (slowReport) Close(context.Context) error { return nil }

func generate(ctx context.Context, _ datamodel.ScanContext, _ iter.Seq2[datamodel.Report, error]) (plugins.GeneratedReport, error) {
	<-ctx.Done()
	return plugins.GeneratedReport{}, ctx.Err()
}

func main() {}
