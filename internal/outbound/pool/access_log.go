package pool

import (
	"context"
	"fmt"
	"strings"

	"easy_clash_proxies/internal/destination"
	"easy_clash_proxies/internal/logs"
	"easy_clash_proxies/internal/routing"
)

// logAccess records one connection-level entry (Clash/Zashboard style): who
// accessed which domain or IP through which upstream node, and the outcome.
// Target domains are intentionally kept verbatim; credentials are never used.
// A failure includes the sanitized reason so the console line is actionable
// without opening the structured fields.
func logAccess(ctx context.Context, network string, destination destination.Addr, node, result string, attempt int, errText string, elapsedMs float64) {
	info := routing.AccessInfoFromContext(ctx)
	client, user, inbound := info.Client, info.User, info.Inbound
	if client == "" && info.ClientIP.IsValid() {
		client = info.ClientIP.String()
	}
	target := destination.String()
	fields := map[string]any{
		"client": client, "user": user, "target": target, "node": node,
		"network": network, "inbound": inbound, "attempt": attempt,
		"result": result, "elapsed_ms": elapsedMs,
	}
	level := logs.LevelInfo
	if result != "ok" {
		level = logs.LevelWarn
	}
	message := fmt.Sprintf("%s %s -> %s via %s %s", network, logValueOrDash(user), target, logValueOrDash(node), result)
	if result != "ok" {
		if attempt > 0 {
			message += fmt.Sprintf(" attempt=%d", attempt)
		}
		message += fmt.Sprintf(" elapsed=%dms", int64(elapsedMs))
		if errText != "" {
			sanitized := logs.SanitizeError(errText)
			fields["error"] = sanitized
			message += " reason=" + truncateLogText(sanitized, 240)
		}
	}
	logs.Default().Add(logs.Entry{
		Level: level, Category: "access", Source: node,
		Message: message,
		Fields:  fields,
	})
}

// logValueOrDash keeps the message readable when the user or node is unknown:
// an empty node means the failure happened before a member was selected.
func logValueOrDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func truncateLogText(text string, limit int) string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r", " "), "\n", " ")
	if limit <= 0 {
		return text
	}
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit]) + "…"
}

func logReroute(from, to, reason, protocol string, elapsedMs float64) {
	logs.Default().Add(logs.Entry{
		Level: logs.LevelInfo, Category: "reroute", Source: to,
		Message: fmt.Sprintf("reroute %s -> %s reason=%s %.1fms", from, to, reason, elapsedMs),
		Fields: map[string]any{
			"from": from, "to": to, "reason": reason,
			"protocol": protocol, "elapsed_ms": elapsedMs,
		},
	})
}

func logCircuitTransition(node, from, to string) {
	level := logs.LevelInfo
	if to == "open" {
		level = logs.LevelWarn
	}
	logs.Default().Add(logs.Entry{
		Level: level, Category: "circuit", Source: node,
		Message: fmt.Sprintf("circuit %s: %s -> %s", node, from, to),
		Fields:  map[string]any{"from": from, "to": to},
	})
}
