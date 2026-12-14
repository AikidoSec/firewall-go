package config

import (
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/AikidoSec/firewall-go/internal/agent/globals"
	"github.com/AikidoSec/firewall-go/internal/agent/ipaddr"
	"github.com/AikidoSec/firewall-go/internal/log"
	"github.com/AikidoSec/firewall-go/internal/normalize"
)

var (
	serviceConfig      ServiceConfigData
	serviceConfigMutex sync.RWMutex
)

type RateLimiting struct {
	Enabled        bool
	MaxRequests    int
	WindowSizeInMS int
}

type EndpointKey struct {
	Method string
	Route  string
}

type Endpoint struct {
	Method             string                    `json:"method"`
	Route              string                    `json:"route"`
	ForceProtectionOff bool                      `json:"forceProtectionOff"`
	Graphql            any                       `json:"graphql"`
	AllowedIPAddresses ipaddr.MatchList          `json:"allowedIPAddresses"`
	RateLimiting       aikido_types.RateLimiting `json:"rateLimiting"`
}

type UserAgentDetail struct {
	Key     string
	Pattern *regexp.Regexp
}

type ServiceConfigData struct {
	ConfigUpdatedAt                 time.Time
	Endpoints                       []Endpoint
	BlockedUserIDs                  map[string]bool
	ExcludedUserIDsFromRateLimiting map[string]bool
	BypassedIPs                     ipaddr.MatchList
	AllowedIPs                      map[string]ipaddr.MatchList
	BlockedIPs                      map[string]ipaddr.MatchList
	MonitoredIPs                    map[string]ipaddr.MatchList
	BlockedUserAgents               *regexp.Regexp
	MonitoredUserAgents             *regexp.Regexp
	UserAgentDetails                []UserAgentDetail
	Block                           bool
	BlockNewOutgoingRequests        bool
	Domains                         []aikido_types.OutboundDomain
	RequestCountExclusionsExact     map[string]bool
	RequestCountExclusionsSuffix    []string
}

//nolint:gocognit // Existing complexity.
func setServiceConfig(cloudConfigFromAgent *aikido_types.CloudConfigData, listsConfig *aikido_types.ListsConfigData) {
	if cloudConfigFromAgent == nil {
		return
	}

	serviceConfigMutex.Lock()
	defer serviceConfigMutex.Unlock()

	serviceConfig.ConfigUpdatedAt = cloudConfigFromAgent.UpdatedAt()

	var endpoints []Endpoint
	for _, ep := range cloudConfigFromAgent.Endpoints {
		endpoints = append(endpoints, Endpoint{
			Method:             ep.Method,
			Route:              ep.Route,
			ForceProtectionOff: ep.ForceProtectionOff,
			AllowedIPAddresses: ipaddr.BuildMatchList("allowedIPs", "allowed", ep.AllowedIPAddresses),
			RateLimiting: aikido_types.RateLimiting{
				Enabled: ep.RateLimiting.Enabled,
			},
		})
	}
	serviceConfig.Endpoints = endpoints

	serviceConfig.BlockNewOutgoingRequests = cloudConfigFromAgent.BlockNewOutgoingRequests
	domains := make([]aikido_types.OutboundDomain, len(cloudConfigFromAgent.Domains))
	copy(domains, cloudConfigFromAgent.Domains)
	serviceConfig.Domains = domains

	serviceConfig.BlockedUserIDs = map[string]bool{}
	for _, userID := range cloudConfigFromAgent.BlockedUserIds {
		serviceConfig.BlockedUserIDs[userID] = true
	}

	serviceConfig.ExcludedUserIDsFromRateLimiting = map[string]bool{}
	for _, userID := range cloudConfigFromAgent.ExcludedUserIdsFromRateLimiting {
		serviceConfig.ExcludedUserIDsFromRateLimiting[userID] = true
	}

	// Omitted or null exclusions leave the current rules unchanged.
	if exclusions := cloudConfigFromAgent.RequestCountExclusions; exclusions != nil {
		serviceConfig.RequestCountExclusionsExact = map[string]bool{}
		for _, route := range exclusions.Exact {
			serviceConfig.RequestCountExclusionsExact[route] = true
		}
		serviceConfig.RequestCountExclusionsSuffix = nil
		for _, suffix := range exclusions.Suffix {
			if suffix != "" {
				serviceConfig.RequestCountExclusionsSuffix = append(serviceConfig.RequestCountExclusionsSuffix, suffix)
			}
		}
	}

	serviceConfig.BypassedIPs = ipaddr.BuildMatchList("bypassedIPs", "bypassed", cloudConfigFromAgent.BypassedIPs)

	if cloudConfigFromAgent.Block == nil {
		globals.AikidoConfig.ConfigMutex.Lock()
		serviceConfig.Block = globals.AikidoConfig.Blocking
		globals.AikidoConfig.ConfigMutex.Unlock()
	} else {
		serviceConfig.Block = *cloudConfigFromAgent.Block
	}

	if listsConfig != nil {
		serviceConfig.AllowedIPs = map[string]ipaddr.MatchList{}
		for _, ipAllowlist := range listsConfig.AllowedIPAddresses {
			if len(ipAllowlist.IPs) == 0 {
				continue
			}

			serviceConfig.AllowedIPs[ipAllowlist.Key] = ipaddr.BuildMatchList(
				ipAllowlist.Source,
				ipAllowlist.Description,
				ipAllowlist.IPs,
			)
		}

		serviceConfig.BlockedIPs = map[string]ipaddr.MatchList{}
		for _, ipBlocklist := range listsConfig.BlockedIPAddresses {
			serviceConfig.BlockedIPs[ipBlocklist.Key] = ipaddr.BuildMatchList(
				ipBlocklist.Source,
				ipBlocklist.Description,
				ipBlocklist.IPs,
			)
		}

		serviceConfig.MonitoredIPs = map[string]ipaddr.MatchList{}
		for _, ipMonitorlist := range listsConfig.MonitoredIPAddresses {
			serviceConfig.MonitoredIPs[ipMonitorlist.Key] = ipaddr.BuildMatchList(
				ipMonitorlist.Source,
				ipMonitorlist.Description,
				ipMonitorlist.IPs,
			)
		}

		if listsConfig.BlockedUserAgents != "" {
			serviceConfig.BlockedUserAgents, _ = regexp.Compile("(?i)" + listsConfig.BlockedUserAgents)
		} else {
			serviceConfig.BlockedUserAgents = nil
		}

		if listsConfig.MonitoredUserAgents != "" {
			serviceConfig.MonitoredUserAgents, _ = regexp.Compile("(?i)" + listsConfig.MonitoredUserAgents)
		} else {
			serviceConfig.MonitoredUserAgents = nil
		}

		serviceConfig.UserAgentDetails = nil
		for _, detail := range listsConfig.UserAgentDetails {
			pattern, err := regexp.Compile("(?i)" + detail.Pattern)
			if err != nil {
				continue
			}
			serviceConfig.UserAgentDetails = append(serviceConfig.UserAgentDetails, UserAgentDetail{
				Key:     detail.Key,
				Pattern: pattern,
			})
		}
	}
}

func UpdateServiceConfig(cloudConfig *aikido_types.CloudConfigData, blockListConfig *aikido_types.ListsConfigData) {
	log.Debug("Got cloud config", slog.Any("config", cloudConfig))
	setServiceConfig(cloudConfig, blockListConfig)
}

var CollectAPISchema bool

func GetCloudConfigUpdatedAt() time.Time {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	return serviceConfig.ConfigUpdatedAt
}

// IsIPBlocked function checks the cloud config mutex for blocked IP addresses.
func IsIPBlocked(ip string) (bool, string) {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	ipAddress, err := ipaddr.Parse(ip)
	if err != nil {
		log.Info("Invalid ip address", slog.String("ip", ip))
		return false, ""
	}

	for _, ipBlocklist := range serviceConfig.BlockedIPs {
		if ipBlocklist.Matches(ipAddress) {
			return true, ipBlocklist.Description
		}
	}

	return false, ""
}

// IsIPAllowed checks that the IP is allowed if the global allowed IP list is set.
// Private/local IP addresses are always allowed, even when an allow list is configured.
func IsIPAllowed(ip string) bool {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	if len(serviceConfig.AllowedIPs) == 0 {
		return true
	}

	// Always allow private/local IP addresses (matches Node.js behavior)
	if ipaddr.IsPrivateIP(ip) {
		return true
	}

	ipAddress, err := ipaddr.Parse(ip)
	if err != nil {
		log.Info("Invalid ip address", slog.String("ip", ip))
		return false
	}

	for _, ipAllowlist := range serviceConfig.AllowedIPs {
		if ipAllowlist.Matches(ipAddress) {
			return true
		}
	}

	return false
}

// IsUserAgentBlocked returns true if we block (e.g. bot blocking), and a string with the reason why.
func IsUserAgentBlocked(userAgent string) (bool, string) {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	if serviceConfig.BlockedUserAgents == nil {
		return false, ""
	}

	if serviceConfig.BlockedUserAgents.MatchString(userAgent) {
		return true, "bot detection"
	}

	return false, ""
}

// IsMonitoredUserAgent returns true if the user agent matches the monitored regex.
func IsMonitoredUserAgent(userAgent string) bool {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	if serviceConfig.MonitoredUserAgents == nil {
		return false
	}

	return serviceConfig.MonitoredUserAgents.MatchString(userAgent)
}

// GetMatchingMonitoredIPKeys returns the keys of all monitored IP lists that match the given IP.
func GetMatchingMonitoredIPKeys(ip string) []string {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	ipAddress, err := ipaddr.Parse(ip)
	if err != nil {
		return nil
	}

	var keys []string
	for key, ipList := range serviceConfig.MonitoredIPs {
		if ipList.Matches(ipAddress) {
			keys = append(keys, key)
		}
	}
	return keys
}

// GetMatchingBlockedIPKeys returns the keys of all blocked IP lists that match the given IP.
func GetMatchingBlockedIPKeys(ip string) []string {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	ipAddress, err := ipaddr.Parse(ip)
	if err != nil {
		return nil
	}

	var keys []string
	for key, ipList := range serviceConfig.BlockedIPs {
		if ipList.Matches(ipAddress) {
			keys = append(keys, key)
		}
	}
	return keys
}

// GetMatchingUserAgentKeys returns the keys of all user agent detail patterns that match the given user agent.
func GetMatchingUserAgentKeys(userAgent string) []string {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	var keys []string
	for _, detail := range serviceConfig.UserAgentDetails {
		if detail.Pattern.MatchString(userAgent) {
			keys = append(keys, detail.Key)
		}
	}
	return keys
}

func IsUserBlocked(userID string) bool {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	return keyExists(serviceConfig.BlockedUserIDs, userID)
}

func IsUserExcludedFromRateLimiting(userID string) bool {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	return keyExists(serviceConfig.ExcludedUserIDsFromRateLimiting, userID)
}

// IsExcludedFromRequestCount matches routes without affecting discovery or protection.
func IsExcludedFromRequestCount(route string) bool {
	if route == "" {
		return false
	}

	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	if keyExists(serviceConfig.RequestCountExclusionsExact, route) {
		return true
	}
	for _, suffix := range serviceConfig.RequestCountExclusionsSuffix {
		if strings.HasSuffix(route, suffix) {
			return true
		}
	}
	return false
}

func SetUserBlocked(userID string) {
	serviceConfigMutex.Lock()
	defer serviceConfigMutex.Unlock()

	if serviceConfig.BlockedUserIDs == nil {
		serviceConfig.BlockedUserIDs = map[string]bool{}
	}

	serviceConfig.BlockedUserIDs[userID] = true
}

func IsIPBypassed(ip string) bool {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	ipAddress, err := ipaddr.Parse(ip)
	if err != nil {
		log.Debug("Invalid ip address", slog.String("ip", ip))
		return false
	}

	return serviceConfig.BypassedIPs.Matches(ipAddress)
}

func ShouldBlockHostname(hostname string) bool {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	hostname = normalize.Hostname(hostname)

	// Check if it's in the known list
	for _, domain := range serviceConfig.Domains {
		if domain.Hostname != hostname {
			continue
		}

		return domain.Mode == "block"
	}

	return serviceConfig.BlockNewOutgoingRequests
}

func GetEndpoints() []Endpoint {
	serviceConfigMutex.RLock()
	defer serviceConfigMutex.RUnlock()

	return serviceConfig.Endpoints
}

func keyExists[K comparable, V any](m map[K]V, key K) bool {
	_, exists := m[key]
	return exists
}
