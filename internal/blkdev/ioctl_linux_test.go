// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-blockstore.
//
// Licensed under the Apache License, Version 2.0; you may not use this file
// except in compliance with the License. See the LICENSE file or visit
// https://www.apache.org/licenses/LICENSE-2.0
//
// Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package blkdev

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestTranslateIoctlError covers the table the conversion exists for. A bare
// errno is what the syscall gives back and what dd and blkdiscard used to spare
// the caller: ENOTTY reads as "inappropriate ioctl for device", which sends
// somebody looking for a terminal.
func TestTranslateIoctlError(t *testing.T) {
	cases := map[string]struct {
		in   error
		want error
	}{
		"not a block device":      {in: unix.ENOTTY, want: ErrNotBlockDevice},
		"zeroing unsupported":     {in: unix.EOPNOTSUPP, want: ErrZeroOutUnsupported},
		"anything else is kept":   {in: unix.EIO, want: unix.EIO},
		"a non-errno is kept too": {in: os.ErrClosed, want: os.ErrClosed},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := translateIoctlError(tc.in); !errors.Is(got, tc.want) {
				t.Errorf("translateIoctlError(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// TestCopyReportsAFailedFlush: a FIFO accepts the write and refuses the fsync.
func TestCopyReportsAFailedFlush(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	writeFile(t, src, []byte("go-blockstore"))

	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	// Both FIFO ends block until the other opens, so the reader is started first and joined after.
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, err := os.OpenFile(fifo, os.O_RDONLY, 0)
		if err != nil {
			return
		}
		defer func() { _ = r.Close() }()
		_, _ = io.Copy(io.Discard, r)
	}()

	err := Copy(t.Context(), src, fifo)
	<-done

	if err == nil {
		t.Fatal("Copy reported success over a destination that cannot be flushed")
	}
	var copyErr *CopyError
	if !errors.As(err, &copyErr) {
		t.Fatalf("error is not a *CopyError: %v", err)
	}
	if copyErr.Op != "flushing the destination" {
		t.Errorf("failed at %q, want the flush", copyErr.Op)
	}
}

// TestCopyReportsACancellationOnceTheTransferIsUnderWay: a copy canceled mid-transfer stops and reports it.
func TestCopyReportsACancellationOnceTheTransferIsUnderWay(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "fifo")
	dst := filepath.Join(dir, "dst")
	writeFile(t, dst, make([]byte, 64))

	if err := unix.Mkfifo(src, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w, err := os.OpenFile(src, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		// The write completes before the caller gives up, so the copy is under
		// way rather than refused at the door.
		_, _ = w.WriteString("go-blockstore")
		cancel()
		_ = w.Close()
	}()

	err := Copy(ctx, src, dst)
	<-done

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Copy = %v, want it to wrap context.Canceled", err)
	}
	var copyErr *CopyError
	if !errors.As(err, &copyErr) || copyErr.Source != src || copyErr.Destination != dst {
		t.Errorf("error does not carry the copy's ends: %v", err)
	}
}
