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
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	criconfig "github.com/containerd/containerd/v2/internal/cri/config"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
)

// sandboxBlob is a part of the default sandbox image.
type sandboxBlob struct {
	desc   imagespec.Descriptor
	data   []byte
	labels map[string]string
}

// createDefaultSandboxImage makes the default sandbox image if ref names it.
// Kubernetes has no pause image for AIX, and a node should not need a registry
// for something this small.
func (c *criService) createDefaultSandboxImage(ctx context.Context, ref string) (bool, error) {
	if ref != criconfig.DefaultSandboxImage {
		return false, nil
	}
	blobs, err := defaultSandboxImage()
	if err != nil {
		return false, err
	}
	// The lease keeps the blobs until the image refers to them.
	ctx, done, err := c.client.WithLease(ctx)
	if err != nil {
		return false, err
	}
	defer done(ctx)
	for _, b := range blobs {
		if err := content.WriteBlob(ctx, c.client.ContentStore(), "aix-pause-"+b.desc.Digest.String(), bytes.NewReader(b.data), b.desc, content.WithLabels(b.labels)); err != nil {
			return false, fmt.Errorf("write a part of the sandbox image: %w", err)
		}
	}
	img := images.Image{Name: ref, Target: blobs[len(blobs)-1].desc}
	if _, err := c.client.ImageService().Create(ctx, img); err != nil && !errdefs.IsAlreadyExists(err) {
		return false, fmt.Errorf("create the sandbox image: %w", err)
	}
	if err := c.ImageService.UpdateImage(ctx, ref); err != nil {
		return false, err
	}
	log.G(ctx).Infof("Created the sandbox image %s", ref)
	return true, nil
}

// defaultSandboxImage returns the parts of the image, the manifest last. Its
// only layer is empty: every container has /usr of the node.
func defaultSandboxImage() ([]sandboxBlob, error) {
	layer := sandboxBlob{data: make([]byte, 1024)} // an empty tar archive
	layer.desc = imagespec.Descriptor{
		MediaType: imagespec.MediaTypeImageLayer,
		Digest:    digest.FromBytes(layer.data),
		Size:      int64(len(layer.data)),
	}
	config, err := jsonBlob(imagespec.MediaTypeImageConfig, imagespec.Image{
		Platform: platforms.DefaultSpec(),
		// sleep ends on SIGTERM. This is the longest time that it accepts.
		Config: imagespec.ImageConfig{Entrypoint: []string{"/usr/bin/sleep", "2147483647"}},
		RootFS: imagespec.RootFS{Type: "layers", DiffIDs: []digest.Digest{layer.desc.Digest}},
	})
	if err != nil {
		return nil, err
	}
	manifest, err := jsonBlob(imagespec.MediaTypeImageManifest, imagespec.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: imagespec.MediaTypeImageManifest,
		Config:    config.desc,
		Layers:    []imagespec.Descriptor{layer.desc},
	})
	if err != nil {
		return nil, err
	}
	manifest.labels = map[string]string{
		"containerd.io/gc.ref.content.config": config.desc.Digest.String(),
		"containerd.io/gc.ref.content.l.0":    layer.desc.Digest.String(),
	}
	return []sandboxBlob{layer, config, manifest}, nil
}

func jsonBlob(mediaType string, v any) (sandboxBlob, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return sandboxBlob{}, err
	}
	return sandboxBlob{
		data: data,
		desc: imagespec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(data), Size: int64(len(data))},
	}, nil
}
