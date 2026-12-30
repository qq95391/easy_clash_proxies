package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const nodeStoreVersion = 1

// Node owners decide which component may replace a record and where it is
// persisted. They do not change how a node is scheduled, verified or displayed.
const (
	OwnerConfig       = "config"
	OwnerSubscription = "subscription"
	OwnerExtension    = "extension"
)

// OwnerForSource maps a node origin to its owning lifecycle.
func OwnerForSource(source NodeSource) string {
	switch source {
	case NodeSourceSubscription:
		return OwnerSubscription
	case NodeSourceMapping, NodeSourceFreePool, NodeSourceExternalPool:
		return OwnerExtension
	default:
		return OwnerConfig
	}
}

// IsExtension reports whether the source is admitted by the extension pipeline.
func (s NodeSource) IsExtension() bool { return OwnerForSource(s) == OwnerExtension }

type nodeStoreFile struct {
	Version   int          `json:"version"`
	UpdatedAt string       `json:"updated_at"`
	Nodes     []NodeConfig `json:"nodes"`
}

var nodeStoreMu sync.Mutex

// NodeStorePath returns the unified node store location for this config.
func (c *Config) NodeStorePath() string {
	if c == nil || c.filePath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.filePath), "nodes.json")
}

func cloneNodeList(nodes []NodeConfig) []NodeConfig {
	out := make([]NodeConfig, len(nodes))
	for i := range nodes {
		out[i] = nodes[i]
		if nodes[i].Tags != nil {
			out[i].Tags = append([]string(nil), nodes[i].Tags...)
		}
		if out[i].Owner == "" {
			out[i].Owner = OwnerForSource(out[i].Source)
		}
	}
	return out
}

func readNodeStoreFile(path string) ([]NodeConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file nodeStoreFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("decode node store %q: %w", path, err)
	}
	for i := range file.Nodes {
		if file.Nodes[i].Owner == "" {
			file.Nodes[i].Owner = OwnerForSource(file.Nodes[i].Source)
		}
	}
	return file.Nodes, nil
}

func writeNodeStoreFile(path string, nodes []NodeConfig) error {
	if path == "" {
		return errors.New("node store path is empty")
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	clean := cloneNodeList(nodes)
	file := nodeStoreFile{
		Version:   nodeStoreVersion,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Nodes:     clean,
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("encode node store %q: %w", path, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write node store %q: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace node store %q: %w", path, err)
	}
	return nil
}

// ReadNodeStore returns a copy of every stored node record.
func ReadNodeStore(path string) ([]NodeConfig, error) {
	if path == "" {
		return nil, errors.New("node store path is empty")
	}
	nodeStoreMu.Lock()
	defer nodeStoreMu.Unlock()
	return readNodeStoreFile(path)
}

// UpdateNodeStore performs a locked read-modify-write over the unified store.
func UpdateNodeStore(path string, mutate func([]NodeConfig) ([]NodeConfig, error)) ([]NodeConfig, error) {
	if path == "" {
		return nil, errors.New("node store path is empty")
	}
	nodeStoreMu.Lock()
	defer nodeStoreMu.Unlock()
	current, err := readNodeStoreFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		current = nil
	}
	next, err := mutate(cloneNodeList(current))
	if err != nil {
		return nil, err
	}
	if err := writeNodeStoreFile(path, next); err != nil {
		return nil, err
	}
	return cloneNodeList(next), nil
}

// ReplaceSourceNodes swaps every record matching one of sources with nodes.
func ReplaceSourceNodes(path string, sources []NodeSource, nodes []NodeConfig) ([]NodeConfig, error) {
	drop := make(map[NodeSource]bool, len(sources))
	for _, source := range sources {
		drop[source] = true
	}
	return UpdateNodeStore(path, func(current []NodeConfig) ([]NodeConfig, error) {
		out := make([]NodeConfig, 0, len(current)+len(nodes))
		for _, node := range current {
			if !drop[node.Source] {
				out = append(out, node)
			}
		}
		for _, node := range nodes {
			node.Owner = OwnerForSource(node.Source)
			out = append(out, node)
		}
		return out, nil
	})
}

// mergeRuntimeIntoStore writes runtime nodes back per owner while keeping
// ignored extension records that are deliberately absent from the runtime.
func mergeRuntimeIntoStore(existing, runtime []NodeConfig) []NodeConfig {
	out := make([]NodeConfig, 0, len(existing)+len(runtime))
	seen := make(map[string]bool, len(runtime))
	runtimeKeys := make(map[string]bool, len(runtime))
	for _, node := range runtime {
		runtimeKeys[storeKey(node)] = true
	}
	// Ignored extension records survive unless the runtime explicitly contains them.
	for _, node := range existing {
		if OwnerForSource(node.Source) == OwnerExtension && node.Ignored && !runtimeKeys[storeKey(node)] {
			out = append(out, node)
			seen[storeKey(node)] = true
		}
	}
	for _, node := range runtime {
		key := storeKey(node)
		if seen[key] {
			continue
		}
		seen[key] = true
		if node.Owner == "" {
			node.Owner = OwnerForSource(node.Source)
		}
		out = append(out, node)
	}
	return out
}

func storeKey(n NodeConfig) string {
	if key := n.NodeKey(); key != "" {
		return key
	}
	if key := DedupeKey(n.URI); key != "" {
		return key
	}
	return strings.TrimSpace(n.Name)
}

// SaveNodeStore merges runtime nodes into the unified store by owner.
func (c *Config) saveNodesLocked() error {
	path := c.NodeStorePath()
	if path == "" {
		return errors.New("config file path is unknown")
	}
	_, err := UpdateNodeStore(path, func(current []NodeConfig) ([]NodeConfig, error) {
		merged := mergeRuntimeIntoStore(current, c.Nodes)
		byKey := make(map[string]NodeConfig, len(c.Nodes))
		for _, node := range c.Nodes {
			byKey[storeKey(node)] = node
		}
		for i := range merged {
			if runtime, ok := byKey[storeKey(merged[i])]; ok {
				merged[i].Port = runtime.Port
				if runtime.Name != "" {
					merged[i].Name = runtime.Name
				}
			}
		}
		return merged, nil
	})
	return err
}

// IgnoreNode marks the stored node as ignored so source refreshes never
// re-admit it. It returns true when a matching extension record was updated.
func IgnoreNode(path, name string) (NodeConfig, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return NodeConfig{}, false, errors.New("empty node name")
	}
	var matched NodeConfig
	found := false
	_, err := UpdateNodeStore(path, func(current []NodeConfig) ([]NodeConfig, error) {
		for i := range current {
			if OwnerForSource(current[i].Source) != OwnerExtension {
				continue
			}
			if current[i].Name == name || current[i].NodeKey() == name {
				current[i].Ignored = true
				current[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
				matched = current[i]
				found = true
			}
		}
		return current, nil
	})
	if err != nil {
		return NodeConfig{}, false, err
	}
	return matched, found, nil
}

// LegacyExtensionCachePath resolves the retired extension cache file.
func (c *Config) LegacyExtensionCachePath() string {
	if c == nil {
		return ""
	}
	name := strings.TrimSpace(c.Extension.CacheFile)
	if name == "" {
		name = "extension_nodes.txt"
	}
	if filepath.IsAbs(name) {
		return name
	}
	if c.filePath != "" {
		candidate := filepath.Join(filepath.Dir(c.filePath), name)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return name
}

// migrateLegacyExtensionCache imports extension_nodes.txt once during migration.
func (c *Config) migrateLegacyExtensionCache() error {
	path := c.LegacyExtensionCachePath()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	source := NodeSourceFreePool
	detail := "cache"
	tags := []string{"cache"}
	if c.Extension.Mapping.Enabled {
		source = NodeSourceMapping
		detail = "cache"
		tags = []string{"mapping", "cache"}
	}
	added := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !IsProxyURI(line) {
			continue
		}
		name := ExtractNodeName(line)
		if name == "" {
			name = "cached"
		}
		c.Nodes = append(c.Nodes, NodeConfig{
			Name: name, URI: line, Source: source, SourceDetail: detail, Tags: append([]string(nil), tags...),
			Owner: OwnerExtension,
		})
		added++
	}
	if added > 0 {
		log.Printf("📦 Migrated %d legacy extension node(s) from %s", added, path)
	}
	return nil
}
