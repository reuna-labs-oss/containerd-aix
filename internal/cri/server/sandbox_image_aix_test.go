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
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/platforms"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

// The image has to be readable in the way that any other image is.
func TestDefaultSandboxImage(t *testing.T) {
	blobs, err := defaultSandboxImage()
	require.NoError(t, err)
	store, err := local.NewStore(t.TempDir())
	require.NoError(t, err)
	for _, b := range blobs {
		require.NoError(t, content.WriteBlob(t.Context(), store, b.desc.Digest.String(), bytes.NewReader(b.data), b.desc))
	}
	target := blobs[len(blobs)-1].desc

	img := images.Image{Target: target}
	diffIDs, err := img.RootFS(t.Context(), store, platforms.Default())
	require.NoError(t, err)
	require.Len(t, diffIDs, 1)
	manifest, err := images.Manifest(t.Context(), store, target, platforms.Default())
	require.NoError(t, err)
	require.Equal(t, diffIDs[0], manifest.Layers[0].Digest)
	require.Equal(t, imagespec.MediaTypeImageLayer, manifest.Layers[0].MediaType)
}
