package ext

import (
	"sort"
	"strings"
	"time"

	"easy_clash_proxies/internal/config"
	"easy_clash_proxies/internal/verify"
)

const admissionLogCapacity = 2000

// AdmissionRecord captures one complete node inspection result for the
// mapping admission/verification log view.
type AdmissionRecord struct {
	At           string         `json:"at"`
	Trigger      string         `json:"trigger"` // admission | recheck | manual
	Node         string         `json:"node"`
	Endpoint     string         `json:"endpoint"`
	Source       string         `json:"source,omitempty"`
	SourceDetail string         `json:"source_detail,omitempty"`
	Outcome      string         `json:"outcome"` // admitted|rejected|blacklisted|cached_admitted|cached_rejected|verified|failed|skipped
	Reason       string         `json:"reason,omitempty"`
	Score        int            `json:"score"`
	MinScore     int            `json:"min_score,omitempty"`
	Grade        string         `json:"grade,omitempty"`
	LatencyMS    int64          `json:"latency_ms,omitempty"`
	ExitIP       string         `json:"exit_ip,omitempty"`
	Genuine      *bool          `json:"genuine,omitempty"`
	MITM         *bool          `json:"mitm_suspected,omitempty"`
	Error        string         `json:"error,omitempty"`
	Result       *verify.Result `json:"result,omitempty"`
}

func (o *Orchestrator) appendAdmissionRecords(records ...AdmissionRecord) {
	if len(records) == 0 {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	o.mu.Lock()
	for i := range records {
		if records[i].At == "" {
			records[i].At = now
		}
	}
	o.admissionLogs = append(o.admissionLogs, records...)
	if len(o.admissionLogs) > admissionLogCapacity {
		o.admissionLogs = append([]AdmissionRecord(nil), o.admissionLogs[len(o.admissionLogs)-admissionLogCapacity:]...)
	}
	o.mu.Unlock()
}

func makeAdmissionRecord(trigger string, node config.NodeConfig, res *verify.Result, outcome, reason string, minScore int) AdmissionRecord {
	rec := AdmissionRecord{
		Trigger: trigger, Node: safeNodeName(node), Endpoint: nodeIdentity(node),
		Source: string(node.Source), SourceDetail: node.SourceDetail,
		Outcome: outcome, Reason: reason, MinScore: minScore,
	}
	if res != nil {
		copied := *res
		rec.Result = &copied
		rec.Score = res.Score
		rec.Grade = res.Grade
		rec.LatencyMS = res.LatencyMS
		rec.ExitIP = res.ExitIP
		genuine := res.Genuine
		mitm := res.MITMSuspected
		rec.Genuine = &genuine
		rec.MITM = &mitm
		if res.Error != "" {
			rec.Error = res.Error
		}
		if res.Skipped != "" && rec.Reason == "" {
			rec.Reason = "skipped:" + res.Skipped
		}
	}
	return rec
}

// AdmissionRecords returns newest-first records filtered by trigger, outcome
// and a case-insensitive substring query.
func (o *Orchestrator) AdmissionRecords(limit int, trigger, outcome, query string) []AdmissionRecord {
	o.mu.RLock()
	records := append([]AdmissionRecord(nil), o.admissionLogs...)
	o.mu.RUnlock()
	trigger = strings.ToLower(strings.TrimSpace(trigger))
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	query = strings.ToLower(strings.TrimSpace(query))
	out := make([]AdmissionRecord, 0, len(records))
	for i := len(records) - 1; i >= 0; i-- {
		rec := records[i]
		if trigger != "" && trigger != "all" && strings.ToLower(rec.Trigger) != trigger {
			continue
		}
		if outcome != "" && outcome != "all" && strings.ToLower(rec.Outcome) != outcome {
			continue
		}
		if query != "" {
			hay := strings.ToLower(strings.Join([]string{rec.Node, rec.Endpoint, rec.Source, rec.SourceDetail, rec.Reason, rec.Error, rec.Outcome}, " "))
			if !strings.Contains(hay, query) {
				continue
			}
		}
		out = append(out, rec)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// AdmissionSummary aggregates the latest records by outcome for the subpage.
func (o *Orchestrator) AdmissionSummary() map[string]int {
	o.mu.RLock()
	defer o.mu.RUnlock()
	out := make(map[string]int)
	for _, rec := range o.admissionLogs {
		out["total"]++
		out[rec.Outcome]++
	}
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return out
}

// RecordManualAdmission appends a manual strict-verification result.
func (o *Orchestrator) RecordManualAdmission(node config.NodeConfig, res verify.Result) {
	outcome := "verified"
	reason := ""
	if res.Skipped != "" {
		outcome = "skipped"
		reason = "skipped:" + res.Skipped
	} else if !res.Reachable {
		outcome = "failed"
	}
	o.appendAdmissionRecords(makeAdmissionRecord("manual", node, &res, outcome, reason, 0))
}
