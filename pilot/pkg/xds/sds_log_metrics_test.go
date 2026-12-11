// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package xds

import (
	"regexp"
	"testing"

	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"istio.io/istio/pilot/pkg/model"
	"istio.io/istio/pilot/pkg/model/credentials"
	istiolog "istio.io/istio/pkg/log"
	"istio.io/istio/pkg/spiffe"
	"istio.io/istio/pkg/test/util/assert"
)

func TestUnauthorizedCertificateLogMatchesMetrics(t *testing.T) {
	core, observed := observer.New(zapcore.WarnLevel)
	options := istiolog.DefaultOptions().WithExtension(func(zapcore.Core) (zapcore.Core, func() error, error) {
		return core, func() error { return nil }, nil
	})
	previousLevel := log.GetOutputLevel()
	options.SetOutputLevel("ads", istiolog.WarnLevel)
	assert.NoError(t, istiolog.Configure(options))
	t.Cleanup(func() {
		assert.NoError(t, istiolog.Configure(istiolog.DefaultOptions()))
		log.SetOutputLevel(previousLevel)
	})

	proxy := &model.Proxy{
		ID:               "ufm-test-gateway-istio-7b46bdf7bf-7z22q.core",
		VerifiedIdentity: &spiffe.Identity{Namespace: "core"},
	}
	const prefix = `proxy \S+ attempted to access unauthorized certificates `
	proxyRE := regexp.MustCompile(`proxy (\S+) attempted to access unauthorized certificates `)
	certificateREs := []*regexp.Regexp{
		regexp.MustCompile(prefix + `([^,\s:]+)[,:] `),
		regexp.MustCompile(prefix + `[^,\s:]+, ([^,\s:]+)[,:] `),
	}
	for _, names := range [][]string{{"ufm-test-tls"}, {"ufm-test-tls", "ufm-test-tls-2"}} {
		resources := make([]SecretResource, len(names))
		for i, name := range names {
			resources[i] = SecretResource{SecretResource: credentials.SecretResource{
				Name: name, Namespace: "certs", ResourceType: credentials.KubernetesGatewaySecretType,
			}}
		}
		assert.Equal(t, len(filterAuthorizedResources(resources, proxy, nil)), 0)
		logs := observed.TakeAll()
		assert.Equal(t, len(logs), 1)
		assert.Equal(t, proxyRE.FindStringSubmatch(logs[0].Message), []string{
			"proxy " + proxy.ID + " attempted to access unauthorized certificates ", proxy.ID,
		})
		var got []string
		for _, re := range certificateREs {
			if match := re.FindStringSubmatch(logs[0].Message); match != nil {
				got = append(got, match[1])
			}
		}
		assert.Equal(t, got, names, logs[0].Message)
	}
}
