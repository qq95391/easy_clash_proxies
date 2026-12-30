package builder

import (
	"fmt"
	"testing"

	"easy_clash_proxies/internal/config"
)

func TestBuildNodeMapping_ClashGRPCServiceName(t *testing.T) {
	tests := []struct {
		name        string
		serviceName string
		omitOptions bool
	}{
		{name: "plain", serviceName: "my-grpc-service"},
		{name: "reserved_characters", serviceName: "grpc/service+name ?mode=test&percent=%#服务"},
		{name: "empty"},
		{name: "missing_options", omitOptions: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			grpcOptions := ""
			if !tt.omitOptions {
				grpcOptions = fmt.Sprintf("    grpc-opts:\n      grpc-service-name: %q\n", tt.serviceName)
			}
			content := fmt.Sprintf(`proxies:
  - name: vmess
    type: vmess
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    tls: true
%s  - name: trojan
    type: trojan
    server: example.com
    port: 443
    password: test-password
    network: grpc
%s  - name: vless
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    tls: true
%s`, grpcOptions, grpcOptions, grpcOptions)

			nodes, err := config.ParseSubscriptionContent(content)
			if err != nil {
				t.Fatalf("parse Clash subscription: %v", err)
			}
			if len(nodes) != 3 {
				t.Fatalf("expected 3 parsed nodes, got %d", len(nodes))
			}
			for _, node := range nodes {
				t.Run(node.Name, func(t *testing.T) {
					mapping, err := buildNodeMapping(node, node.Name, false)
					if err != nil {
						t.Fatalf("build mapping from Clash node %q: %v", node.Name, err)
					}
					if mapping["type"] != node.Name {
						t.Fatalf("expected type %q, got %v", node.Name, mapping["type"])
					}
					if mapping["network"] != "grpc" {
						t.Fatalf("expected grpc network, got %v", mapping["network"])
					}
					opts, ok := mapping["grpc-opts"].(map[string]any)
					if !ok {
						t.Fatalf("expected grpc-opts, got %T", mapping["grpc-opts"])
					}
					if got, _ := opts["grpc-service-name"].(string); got != tt.serviceName {
						t.Fatalf("gRPC service name not preserved: got %q, want %q", got, tt.serviceName)
					}
					upstream, err := newMihomoUpstream(mapping)
					if err != nil {
						t.Fatalf("mihomo rejected mapping: %v", err)
					}
					_ = upstream.Close()
				})
			}
		})
	}
}
