//go:build !linux

package handler

func extraResumeModes() map[string]resumeMode { return nil }
