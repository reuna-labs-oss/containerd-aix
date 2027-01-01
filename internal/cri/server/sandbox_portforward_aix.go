/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/containerd/errdefs"
	"github.com/containerd/typeurl/v2"

	criconfig "github.com/containerd/containerd/v2/internal/cri/config"
	sandboxstore "github.com/containerd/containerd/v2/internal/cri/store/sandbox"
	"github.com/containerd/containerd/v2/internal/wpar"
)

// portForward connects stream to a port of the sandbox until one side closes.
// Host-mode sandboxes use the network of the node. A WPAR has a loopback
// interface of its own, which cannot be reached from here; connecting to the
// port of the node instead would reach something else.
func (c *criService) portForward(ctx context.Context, id string, port int32, stream io.ReadWriteCloser) error {
	defer stream.Close()
	s, err := c.sandboxStore.Get(id)
	if err != nil {
		return fmt.Errorf("failed to find sandbox %q in store: %w", id, err)
	}
	mode, err := c.aixMode(s.Metadata)
	if err != nil {
		return err
	}
	if mode != wpar.ModeHost {
		return fmt.Errorf("port forward to a sandbox in a WPAR: %w", errdefs.ErrNotImplemented)
	}

	var (
		dialer net.Dialer
		conn   net.Conn
		errs   []error
	)
	for _, addr := range []string{"127.0.0.1", "::1"} {
		if conn, err = dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(int(port)))); err == nil {
			break
		}
		errs = append(errs, err)
	}
	if conn == nil {
		return fmt.Errorf("failed to connect to port %d of sandbox %q: %w", port, id, errors.Join(errs...))
	}
	defer conn.Close()

	go func() {
		_, _ = io.Copy(conn, stream)
		// The client has sent everything, but the answer may still come.
		_ = conn.(*net.TCPConn).CloseWrite()
	}()
	errCh := make(chan error, 1)
	go func() {
		_, err := io.Copy(stream, conn)
		errCh <- err
	}()
	select {
	case err = <-errCh:
	case <-ctx.Done():
		err = ctx.Err()
	}
	return err
}

// aixMode returns the mode in which the shim runs the sandbox.
func (c *criService) aixMode(s sandboxstore.Metadata) (wpar.Mode, error) {
	ociRuntime, err := c.config.GetSandboxRuntime(s.Config, s.RuntimeHandler)
	if err != nil {
		return "", fmt.Errorf("failed to get sandbox runtime: %w", err)
	}
	opts, err := criconfig.GenerateRuntimeOptions(ociRuntime)
	if err != nil {
		return "", fmt.Errorf("failed to read the runtime options: %w", err)
	}
	if opts == nil {
		return wpar.ModeWPAR, nil
	}
	data, err := typeurl.MarshalAnyToProto(opts)
	if err != nil {
		return "", err
	}
	cfg, err := wpar.LoadRuntimeConfig(data)
	if err != nil {
		return "", err
	}
	return cfg.Mode, nil
}
