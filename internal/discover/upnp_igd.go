package discover

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// PortMapping represents a single UPnP IGD router port-forward rule.
type PortMapping struct {
	ExternalPort   int    `json:"external_port"`
	Protocol       string `json:"protocol"`
	InternalClient string `json:"internal_client"`
	InternalPort   int    `json:"internal_port"`
	Description    string `json:"description,omitempty"`
	Enabled        bool   `json:"enabled"`
}

// AuditIGDPortMappings queries an IGD gateway's UPnP WANIPConnection / WANPPPConnection
// SOAP endpoint (strictly validated with IsSafeLocalURL) for up to 32 active port forwards.
func AuditIGDPortMappings(ssdpMap map[string]*SSDPDevice, gatewayIP string) []PortMapping {
	var igdDev *SSDPDevice
	if gatewayIP != "" {
		if d, ok := ssdpMap[gatewayIP]; ok && d.Location != "" {
			igdDev = d
		}
	}
	if igdDev == nil {
		for _, d := range ssdpMap {
			if strings.Contains(strings.ToLower(d.DeviceType), "internetgatewaydevice") && d.Location != "" {
				igdDev = d
				break
			}
		}
	}
	if igdDev == nil || !IsSafeLocalURL(igdDev.Location) {
		return nil
	}

	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get(igdDev.Location)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil
	}

	serviceType, controlURL := ExtractIGDControlURL(string(body), igdDev.Location)
	if controlURL == "" || !IsSafeLocalURL(controlURL) {
		return nil
	}

	var mappings []PortMapping
	for idx := 0; idx < 32; idx++ {
		soapBody := fmt.Sprintf(
			`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:GetGenericPortMappingEntry xmlns:u="%s"><NewPortMappingIndex>%d</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body></s:Envelope>`,
			serviceType, idx,
		)
		req, err := http.NewRequest(http.MethodPost, controlURL, bytes.NewBufferString(soapBody))
		if err != nil {
			break
		}
		req.Header.Set("Content-Type", "text/xml; charset=\"utf-8\"")
		req.Header.Set("SOAPAction", fmt.Sprintf(`"%s#GetGenericPortMappingEntry"`, serviceType))
		r, err := client.Do(req)
		if err != nil {
			break
		}
		rb, _ := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK || strings.Contains(string(rb), "713") || strings.Contains(string(rb), "Fault") {
			break
		}
		pm := ParseIGDMappingResponse(string(rb))
		if pm == nil {
			break
		}
		mappings = append(mappings, *pm)
	}
	return mappings
}

// ExtractIGDControlURL locates the WANIPConnection or WANPPPConnection controlURL
// inside a UPnP InternetGatewayDevice XML descriptor and resolves it against baseURL.
func ExtractIGDControlURL(xml, baseURL string) (serviceType, controlURL string) {
	rest := xml
	for {
		s := strings.Index(rest, "<service>")
		if s < 0 {
			return "", ""
		}
		end := strings.Index(rest[s:], "</service>")
		if end < 0 {
			return "", ""
		}
		block := rest[s : s+end]
		rest = rest[s+end+len("</service>"):]
		st := extractXMLTag(block, "serviceType")
		if strings.Contains(st, "WANIPConnection") || strings.Contains(st, "WANPPPConnection") {
			cu := extractXMLTag(block, "controlURL")
			if cu == "" {
				continue
			}
			base, err := url.Parse(baseURL)
			if err != nil {
				continue
			}
			ref, err := url.Parse(cu)
			if err != nil {
				continue
			}
			return st, base.ResolveReference(ref).String()
		}
	}
}

// ParseIGDMappingResponse parses a GetGenericPortMappingEntry SOAP XML body.
func ParseIGDMappingResponse(xml string) *PortMapping {
	extPortStr := extractXMLTag(xml, "NewExternalPort")
	intPortStr := extractXMLTag(xml, "NewInternalPort")
	client := extractXMLTag(xml, "NewInternalClient")
	proto := extractXMLTag(xml, "NewProtocol")
	if client == "" && extPortStr == "" {
		return nil
	}
	extPort, _ := strconv.Atoi(extPortStr)
	intPort, _ := strconv.Atoi(intPortStr)
	enabled := extractXMLTag(xml, "NewEnabled")
	return &PortMapping{
		ExternalPort:   extPort,
		Protocol:       proto,
		InternalClient: client,
		InternalPort:   intPort,
		Description:    extractXMLTag(xml, "NewPortMappingDescription"),
		Enabled:        enabled == "1" || strings.EqualFold(enabled, "true"),
	}
}
