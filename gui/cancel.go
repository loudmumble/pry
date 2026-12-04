package main

import (
	"context"
	"sync"
)

var (
	reconCancelMu sync.Mutex
	reconCancel   context.CancelFunc

	ciCancelMu sync.Mutex
	ciCancel   context.CancelFunc
)

func beginReconContext() (context.Context, context.CancelFunc) {
	reconCancelMu.Lock()
	defer reconCancelMu.Unlock()
	if reconCancel != nil {
		reconCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	reconCancel = cancel
	return ctx, func() {
		cancel()
		reconCancelMu.Lock()
		reconCancel = nil
		reconCancelMu.Unlock()
	}
}

// ReconStop cancels an in-flight ReconStart run, if any.
func (a *App) ReconStop() {
	reconCancelMu.Lock()
	cancel := reconCancel
	reconCancel = nil
	reconCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func beginCIContext() (context.Context, context.CancelFunc) {
	ciCancelMu.Lock()
	defer ciCancelMu.Unlock()
	if ciCancel != nil {
		ciCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	ciCancel = cancel
	return ctx, func() {
		cancel()
		ciCancelMu.Lock()
		ciCancel = nil
		ciCancelMu.Unlock()
	}
}

// CIStop cancels an in-flight CIRun pipeline execution, if any.
func (a *App) CIStop() {
	ciCancelMu.Lock()
	cancel := ciCancel
	ciCancel = nil
	ciCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}
