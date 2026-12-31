package libcore

import (
	"encoding/json"
	"strconv"
)

// stripDNSDetourToEmptyDirect removes DNS detours that point at an empty
// direct outbound. mbox 1.14 rejects those at start, while an omitted detour
// already dials directly. Non-empty direct outbounds and non-direct detours
// are left unchanged.
func stripDNSDetourToEmptyDirect(configJSON []byte) []byte {
	var root map[string]any
	if err := json.Unmarshal(configJSON, &root); err != nil {
		return configJSON
	}
	emptyDirect := emptyDirectOutboundTags(root["outbounds"])
	dns, _ := root["dns"].(map[string]any)
	if dns == nil {
		return configJSON
	}
	servers, _ := dns["servers"].([]any)
	changed := false
	for _, item := range servers {
		server, _ := item.(map[string]any)
		if server == nil {
			continue
		}
		detour, _ := server["detour"].(string)
		if detour != "" && emptyDirect[detour] {
			delete(server, "detour")
			changed = true
		}
	}
	if !changed {
		return configJSON
	}
	rewritten, err := json.Marshal(root)
	if err != nil {
		return configJSON
	}
	return rewritten
}

func emptyDirectOutboundTags(raw any) map[string]bool {
	emptyDirect := map[string]bool{}
	sawDirectTag := false
	outbounds, _ := raw.([]any)
	for i, item := range outbounds {
		outbound, _ := item.(map[string]any)
		if outbound == nil {
			continue
		}
		tag, _ := outbound["tag"].(string)
		if tag == "" {
			tag = strconv.Itoa(i)
		}
		if tag == "direct" {
			sawDirectTag = true
		}
		outboundType, _ := outbound["type"].(string)
		if outboundType == "direct" && isEmptyDirectOutbound(outbound) {
			emptyDirect[tag] = true
		}
	}
	if !sawDirectTag {
		emptyDirect["direct"] = true
	}
	return emptyDirect
}

func isEmptyDirectOutbound(outbound map[string]any) bool {
	for key := range outbound {
		if key != "type" && key != "tag" {
			return false
		}
	}
	return true
}
