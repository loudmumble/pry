package main

import (
	"context"
	"sync"
)

var (
	reconCancelMu sync.Mutex
	reconCancel   context.CancelFunc
	reconRunID    uint64

	ciCancelMu sync.Mutex
	ciCancel   context.CancelFunc
	ciRunID    uint64
)

func beginReconContext() (context.Context, context.CancelFunc) {
	reconCancelMu.Lock()
	defer reconCancelMu.Unlock()
	if reconCancel != nil {
		reconCancel()
	}
	reconRunID++
	myID := reconRunID
	ctx, cancel := context.WithCancel(context.Background())
	reconCancel = cancel
	return ctx, func() {
		cancel()
		reconCancelMu.Lock()
		if reconRunID == myID {
			reconCancel = nil
		}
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
	ciRunID++
	myID := ciRunID
	ctx, cancel := context.WithCancel(context.Background())
	ciCancel = cancel
	return ctx, func() {
		cancel()
		ciCancelMu.Lock()
		if ciRunID == myID {
			ciCancel = nil
		}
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
