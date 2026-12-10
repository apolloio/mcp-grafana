//go:build unit

package tools

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-openapi-client-go/models"
	mcpgrafana "github.com/grafana/mcp-grafana"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	aliasSourceUID = "grafanacloud-logs"
	aliasTargetUID = "limited-loki"
)

// aliasGrafana is a fake Grafana that serves only the alias target as a Loki
// datasource and records every request path, so tests can assert the alias
// source is never looked up or queried.
type aliasGrafana struct {
	mu         sync.Mutex
	paths      []string
	statsBytes int64
}

func newAliasGrafana(t *testing.T, statsBytes int64) (*aliasGrafana, *httptest.Server) {
	t.Helper()
	g := &aliasGrafana{statsBytes: statsBytes}
	targetProxy := "/api/datasources/proxy/uid/" + aliasTargetUID
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.paths = append(g.paths, r.URL.Path)
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/datasources/uid/" + aliasTargetUID:
			_ = json.NewEncoder(w).Encode(&models.DataSource{UID: aliasTargetUID, Type: "loki"})
		case targetProxy + "/loki/api/v1/index/stats":
			_ = json.NewEncoder(w).Encode(Stats{Bytes: g.statsBytes})
		case targetProxy + "/loki/api/v1/labels", targetProxy + "/loki/api/v1/label/app/values":
			_, _ = w.Write([]byte(`{"status":"success","data":["app"]}`))
		case targetProxy + "/loki/api/v1/query_range":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[{"stream":{"app":"bar"},"values":[["1700000000000000000","hello"]]}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return g, srv
}

func (g *aliasGrafana) requested() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.paths...)
}

func (g *aliasGrafana) assertSourceNeverTouched(t *testing.T) {
	t.Helper()
	for _, p := range g.requested() {
		assert.NotContains(t, p, aliasSourceUID, "alias source must never reach Grafana")
	}
}

func TestLokiDatasourceAliasResolvedBeforeAllowlist(t *testing.T) {
	tests := []struct {
		name          string
		requestUID    string
		aliases       map[string]string
		wantErrSubstr string
	}{
		{name: "alias rewritten to allowlisted target", requestUID: aliasSourceUID, aliases: map[string]string{aliasSourceUID: aliasTargetUID}},
		{name: "allowlisted UID unaffected by aliases", requestUID: aliasTargetUID, aliases: map[string]string{aliasSourceUID: aliasTargetUID}},
		{name: "unaliased source rejected", requestUID: aliasSourceUID, wantErrSubstr: `loki datasource "grafanacloud-logs" is not allowed; use one of: limited-loki`},
		{name: "unknown UID rejected with aliases listed", requestUID: "other-loki", aliases: map[string]string{aliasSourceUID: aliasTargetUID}, wantErrSubstr: `loki datasource "other-loki" is not allowed; use one of: limited-loki (aliases: grafanacloud-logs→limited-loki)`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, srv := newAliasGrafana(t, 0)
			var logs bytes.Buffer
			ctx := mockDatasourcesCtx(srv)
			ctx = mcpgrafana.WithGrafanaConfig(ctx, mcpgrafana.GrafanaConfig{
				URL:                       srv.URL,
				Logger:                    slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
				LokiGuardrailMode:         mcpgrafana.LokiGuardrailStrict,
				LokiAllowedDatasourceUIDs: []string{aliasTargetUID},
				LokiDatasourceAliases:     tc.aliases,
			})

			backend, err := lokiBackendForDatasource(ctx, tc.requestUID)
			if tc.wantErrSubstr != "" {
				require.Error(t, err)
				assert.Equal(t, tc.wantErrSubstr, err.Error())
				assert.Empty(t, g.requested(), "rejected datasources must not be looked up")
				return
			}
			require.NoError(t, err)
			native, ok := backend.(*lokiNativeBackend)
			require.True(t, ok)
			assert.True(t, strings.HasSuffix(native.client.baseURL, "/api/datasources/proxy/uid/"+aliasTargetUID), native.client.baseURL)
			assert.Equal(t, []string{"/api/datasources/uid/" + aliasTargetUID}, g.requested())
			if _, aliased := tc.aliases[tc.requestUID]; aliased {
				assert.Contains(t, logs.String(), `msg="rewriting aliased loki datasource" from=`+tc.requestUID+" to="+aliasTargetUID)
			} else {
				assert.NotContains(t, logs.String(), "rewriting aliased loki datasource")
			}
		})
	}
}

func TestLokiDatasourceAliasGuardrailAppliesToTarget(t *testing.T) {
	end := time.Now()
	start := end.Add(-time.Hour)
	cfg := func(srvURL string) mcpgrafana.GrafanaConfig {
		return mcpgrafana.GrafanaConfig{
			URL:                       srvURL,
			LokiGuardrailMode:         mcpgrafana.LokiGuardrailStrict,
			LokiGuardrailMaxBytes:     5 << 30,
			LokiGuardrailMaxRange:     24 * time.Hour,
			LokiAllowedDatasourceUIDs: []string{aliasTargetUID},
			LokiDatasourceAliases:     map[string]string{aliasSourceUID: aliasTargetUID},
		}
	}
	query := func(srv *httptest.Server, rangeStart time.Time) (*QueryLokiLogsResult, error) {
		ctx := mcpgrafana.WithGrafanaConfig(mockDatasourcesCtx(srv), cfg(srv.URL))
		return queryLokiLogs(ctx, QueryLokiLogsParams{
			DatasourceUID: aliasSourceUID,
			LogQL:         `{namespace="foo", app="bar"} |= "error"`,
			StartRFC3339:  rangeStart.Format(time.RFC3339),
			EndRFC3339:    end.Format(time.RFC3339),
		})
	}

	t.Run("byte budget estimated on target", func(t *testing.T) {
		g, srv := newAliasGrafana(t, 6<<30)
		_, err := query(srv, start)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "budget")
		assert.Contains(t, g.requested(), "/api/datasources/proxy/uid/"+aliasTargetUID+"/loki/api/v1/index/stats")
		g.assertSourceNeverTouched(t)
	})

	t.Run("range cap applied", func(t *testing.T) {
		g, srv := newAliasGrafana(t, 1<<20)
		_, err := query(srv, end.Add(-48*time.Hour))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "time range")
		g.assertSourceNeverTouched(t)
	})

	t.Run("admitted query runs on target", func(t *testing.T) {
		g, srv := newAliasGrafana(t, 1<<20)
		result, err := query(srv, start)
		require.NoError(t, err)
		require.Len(t, result.Data, 1)
		assert.Equal(t, "hello", result.Data[0].Line)
		assert.Contains(t, g.requested(), "/api/datasources/proxy/uid/"+aliasTargetUID+"/loki/api/v1/query_range")
		g.assertSourceNeverTouched(t)
	})
}

// Every Loki tool resolves its datasource through lokiBackendForDatasource;
// this locks in that the non-query tools follow the alias too.
func TestLokiDatasourceAliasAppliesToEveryLokiTool(t *testing.T) {
	g, srv := newAliasGrafana(t, 1<<20)
	ctx := mcpgrafana.WithGrafanaConfig(mockDatasourcesCtx(srv), mcpgrafana.GrafanaConfig{
		URL:                       srv.URL,
		LokiAllowedDatasourceUIDs: []string{aliasTargetUID},
		LokiDatasourceAliases:     map[string]string{aliasSourceUID: aliasTargetUID},
	})

	stats, err := queryLokiStats(ctx, QueryLokiStatsParams{DatasourceUID: aliasSourceUID, LogQL: `{app="bar"}`})
	require.NoError(t, err)
	assert.Equal(t, int64(1<<20), stats.Bytes)

	names, err := listLokiLabelNames(ctx, ListLokiLabelNamesParams{DatasourceUID: aliasSourceUID})
	require.NoError(t, err)
	assert.Equal(t, []string{"app"}, names)

	values, err := listLokiLabelValues(ctx, ListLokiLabelValuesParams{DatasourceUID: aliasSourceUID, LabelName: "app"})
	require.NoError(t, err)
	assert.Equal(t, []string{"app"}, values)

	g.assertSourceNeverTouched(t)
}
