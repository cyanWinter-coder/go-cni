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

package cni

import (
	"os"
	"path/filepath"

	cnilibrary "github.com/containernetworking/cni/libcni"
)

// newCNIConfigForTest builds a libcni runtime backed by the phase-classifying
// plugin executor. The CNI result cache is redirected under pluginDir so tests
// never touch the privileged /var/lib/cni location.
func newCNIConfigForTest(pluginDir string) *cnilibrary.CNIConfig {
	return cnilibrary.NewCNIConfigWithCacheDir(
		[]string{pluginDir},
		filepath.Join(pluginDir, "cache"),
		newPluginExec(os.Stderr),
	)
}
