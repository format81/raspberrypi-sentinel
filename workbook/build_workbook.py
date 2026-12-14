#!/usr/bin/env python3
"""Builds the 'Raspberry Pi: Pi-hole, SSH and VPN' Microsoft Sentinel workbook (Notebook/1.0 JSON)."""
import json

CF = "| where '*' in ({Client}) or SrcIpAddr in ({Client})"          # client filter
DNS = "ASimDnsActivityLogs\n| where EventProduct == 'Pi-hole'\n" + CF
AUTH = "ASimAuthenticationEventLogs\n| where DvcHostname == 'raspberrypi'"
NET = "ASimNetworkSessionLogs\n| where DvcHostname == 'raspberrypi'"
WS = "microsoft.operationalinsights/workspaces"

items_by_tab = {"dns": [], "access": [], "hunting": [], "pipeline": []}
queries = []   # (name, query, fixed_ms) for testing


def q(tab, name, title, query, viz, width="50", size=0, fixed_ms=None, extra=None, noparam=False):
    content = {"version": "KqlItem/1.0", "query": query, "size": size, "title": title,
               "queryType": 0, "resourceType": WS, "visualization": viz}
    if fixed_ms:
        content["timeContext"] = {"durationMs": fixed_ms}
    else:
        content["timeContext"] = {"durationMs": 86400000}
        content["timeContextFromParameter"] = "TimeRange"
    if extra:
        content.update(extra)
    items_by_tab[tab].append({"type": 3, "content": content, "customWidth": width, "name": name})
    queries.append((name, query, fixed_ms))


def text(tab, md):
    items_by_tab[tab].append({"type": 1, "content": {"json": md}, "name": "text-%s-%d" % (tab, len(items_by_tab[tab]))})


def tiles(metric_col="Metric", value_col="Value"):
    return {"tileSettings": {
        "titleContent": {"columnMatch": metric_col, "formatter": 1},
        "leftContent": {"columnMatch": value_col, "formatter": 12, "formatOptions": {"palette": "auto"},
                        "numberFormat": {"unit": 0, "options": {"style": "decimal", "maximumFractionDigits": 1}}},
        "showBorder": True}}


def bars(*cols):
    return {"gridSettings": {"formatters": [
        {"columnMatch": c, "formatter": 4, "formatOptions": {"palette": "blue"}} for c in cols]}}


# ------------------------------------------------------------------ Pi-hole DNS
text("dns", "## Pi-hole DNS\nOne record per DNS query, normalized to ASIM by the DCR. "
            "`DvcAction == 'Deny'` means Pi-hole blocked the query.")
q("dns", "dns-tiles", "", DNS + """
| summarize Total = count(), Blocked = countif(DvcAction == 'Deny'),
            Cached = countif(EventOriginalType == 'cached'), Forwarded = countif(EventOriginalType == 'forwarded'),
            Clients = dcount(SrcIpAddr), Domains = dcount(DnsQuery)
| extend BlockedPct = round(100.0 * Blocked / Total, 1), CacheHitPct = round(100.0 * Cached / (Cached + Forwarded), 1)
| project pack_array(
    pack('Metric', 'DNS queries', 'Value', todouble(Total)),
    pack('Metric', 'Blocked', 'Value', todouble(Blocked)),
    pack('Metric', 'Blocked %', 'Value', BlockedPct),
    pack('Metric', 'Cache hit %', 'Value', CacheHitPct),
    pack('Metric', 'Clients', 'Value', todouble(Clients)),
    pack('Metric', 'Unique domains', 'Value', todouble(Domains)))
| mv-expand Row = Column1
| project Metric = tostring(Row.Metric), Value = todouble(Row.Value)""",
  "tiles", width="100", size=4, extra=tiles())
q("dns", "dns-overtime", "Queries over time, allowed and blocked", DNS + """
| summarize Allowed = countif(DvcAction == 'Allow'), Blocked = countif(DvcAction == 'Deny') by bin(TimeGenerated, {TimeRange:grain})""",
  "timechart", width="100")
q("dns", "dns-clients", "Clients", DNS + """
| summarize Queries = count(), Blocked = countif(DvcAction == 'Deny'), Domains = dcount(DnsQuery) by SrcIpAddr
| extend BlockedPct = round(100.0 * Blocked / Queries, 1)
| order by Queries desc""", "table", extra=bars("Queries", "BlockedPct"))
q("dns", "dns-topblocked", "Top blocked domains", DNS + """
| where DvcAction == 'Deny'
| summarize Hits = count(), Clients = dcount(SrcIpAddr), List = take_any(RuleName) by DnsQuery
| top 15 by Hits""", "table", extra=bars("Hits"))
q("dns", "dns-toppermitted", "Top permitted domains", DNS + """
| where DvcAction == 'Allow'
| summarize Queries = count(), Clients = dcount(SrcIpAddr) by DnsQuery
| top 15 by Queries""", "table", extra=bars("Queries"))
q("dns", "dns-topblocked-client", "Top blocked domains per client", DNS + """
| where DvcAction == 'Deny'
| summarize Hits = count() by SrcIpAddr, DnsQuery
| partition hint.strategy=native by SrcIpAddr (top 3 by Hits)
| order by SrcIpAddr asc, Hits desc""", "table", extra=bars("Hits"))
q("dns", "dns-qtypes", "Query types", DNS + """
| summarize Queries = count() by DnsQueryTypeName""", "piechart", width="33")
q("dns", "dns-replies", "Reply types", DNS + """
| extend Reply = iff(DvcAction == 'Deny', 'BLOCKED', tostring(AdditionalFields.PiholeStatus))
| summarize Queries = count() by Reply""", "piechart", width="33")
q("dns", "dns-upstreams", "Upstream servers", DNS + """
| where EventOriginalType == 'forwarded'
| summarize Queries = count() by Upstream = tostring(AdditionalFields.Upstream)""", "piechart", width="33")
q("dns", "dns-heatmap", "Activity by client and hour of day (Europe/Rome)", DNS + """
| extend Hour = hourofday(datetime_utc_to_local(TimeGenerated, 'Europe/Rome'))
| summarize Queries = count() by SrcIpAddr, Hour
| evaluate pivot(Hour, sum(Queries))""", "table", width="100",
  extra={"gridSettings": {"formatters": [{"columnMatch": "^\\d+$", "formatter": 8,
                                          "formatOptions": {"palette": "blue"}}]}})
q("dns", "dns-cdn", "Providers behind CNAME chains", DNS + """
| mv-expand Cname = split(tostring(AdditionalFields.Cnames), ',') to typeof(string)
| where isnotempty(Cname)
| summarize Queries = count() by Provider = strcat_array(array_slice(split(Cname, '.'), -2, -1), '.')
| top 12 by Queries""", "barchart")
q("dns", "dns-rules", "What blocks: gravity, regex, exact lists", DNS + """
| where DvcAction == 'Deny'
| summarize Blocked = count() by RuleName""", "barchart")

# ------------------------------------------------------------------ Access and VPN
text("access", "## SSH, sudo and OpenVPN\nAuthentication events from `auth.log` and OpenVPN, plus packets the "
               "VPN dropped because the tls-auth HMAC was missing (internet scanners).")
q("access", "acc-tiles", "", AUTH + """
| summarize SshFailures = countif(EventProduct == 'OpenSSH' and EventResult == 'Failure'),
            AttackerIps = dcountif(SrcIpAddr, EventProduct == 'OpenSSH' and EventResult == 'Failure'),
            SshLogons = countif(EventProduct == 'OpenSSH' and EventType == 'Logon' and EventResult == 'Success'),
            Sudo = countif(EventProduct == 'sudo'),
            VpnLogons = countif(EventProduct == 'OpenVPN' and EventType == 'Logon' and EventResult == 'Success')
| project pack_array(
    pack('Metric', 'SSH failed logons', 'Value', todouble(SshFailures)),
    pack('Metric', 'Attacking IPs', 'Value', todouble(AttackerIps)),
    pack('Metric', 'SSH logons', 'Value', todouble(SshLogons)),
    pack('Metric', 'sudo', 'Value', todouble(Sudo)),
    pack('Metric', 'VPN logons', 'Value', todouble(VpnLogons)))
| mv-expand Row = Column1
| project Metric = tostring(Row.Metric), Value = todouble(Row.Value)""",
  "tiles", width="100", size=4, extra=tiles())
q("access", "acc-map", "Where failed SSH logons come from", AUTH + """
| where EventProduct == 'OpenSSH' and EventResult == 'Failure' and isnotempty(SrcGeoCountry)
| summarize Attempts = count(), Lat = avg(SrcGeoLatitude), Lon = avg(SrcGeoLongitude) by Country = toupper(SrcGeoCountry)""",
  "map", width="100",
  extra={"mapSettings": {"locInfo": "LatLong", "latitude": "Lat", "longitude": "Lon", "sizeSettings": "Attempts",
                         "sizeAggregation": "Sum", "labelSettings": "Country", "legendMetric": "Attempts",
                         "legendAggregation": "Sum",
                         "itemColorSettings": {"nodeColorField": "Attempts", "colorAggregation": "Sum",
                                               "type": "heatmap", "heatmapPalette": "redBright"}}})
q("access", "acc-attackers", "Top attacking IPs (SSH)", AUTH + """
| where EventProduct == 'OpenSSH' and EventResult == 'Failure'
| summarize Attempts = count(), Users = make_set(TargetUsername, 8), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by SrcIpAddr, Country = toupper(SrcGeoCountry)
| top 20 by Attempts""", "table", extra=bars("Attempts"))
q("access", "acc-users", "Usernames tried by attackers", AUTH + """
| where EventProduct == 'OpenSSH' and EventResult == 'Failure'
| summarize Attempts = count(), Sources = dcount(SrcIpAddr) by TargetUsername
| top 20 by Attempts""", "table", extra=bars("Attempts"))
q("access", "acc-bruteforce-success", "Brute force followed by a successful logon (should be empty)", """let failures = """ + AUTH + """
    | where EventProduct == 'OpenSSH' and EventType == 'Logon' and EventResult == 'Failure'
    | summarize Failures = count(), FirstFail = min(TimeGenerated) by SrcIpAddr;
""" + AUTH + """
| where EventProduct == 'OpenSSH' and EventType == 'Logon' and EventResult == 'Success'
| join kind=inner failures on SrcIpAddr
| where TimeGenerated > FirstFail
| project TimeGenerated, SrcIpAddr, SrcGeoCountry, TargetUsername, LogonMethod, Failures""", "table")
q("access", "acc-ssh-success", "Successful SSH logons", AUTH + """
| where EventProduct == 'OpenSSH' and EventType == 'Logon' and EventResult == 'Success'
| project TimeGenerated, TargetUsername, SrcIpAddr, LogonMethod, Key = tostring(AdditionalFields.KeyFingerprint),
          Outside = not(ipv4_is_private(SrcIpAddr))
| order by TimeGenerated desc""", "table")
q("access", "acc-sudo", "sudo commands", AUTH + """
| where EventProduct == 'sudo'
| project TimeGenerated, ActorUsername, TargetUsername, EventResult, Command = tostring(AdditionalFields.Command)
| order by TimeGenerated desc""", "table")
q("access", "acc-vpn-sessions", "VPN sessions", """let logoffs = """ + AUTH + """
    | where EventProduct == 'OpenVPN' and EventType == 'Logoff'
    | project LogoffTime = TimeGenerated, TargetSessionId;
""" + AUTH + """
| where EventProduct == 'OpenVPN' and EventType == 'Logon' and EventResult == 'Success'
| project LogonTime = TimeGenerated, TargetSessionId, TargetUsername, SrcIpAddr, Country = toupper(SrcGeoCountry),
          City = SrcGeoCity, TunnelIp = tostring(AdditionalFields.TunnelIp)
| join kind=leftouter logoffs on TargetSessionId
| extend Duration = LogoffTime - LogonTime
| project LogonTime, TargetUsername, SrcIpAddr, Country, City, TunnelIp, Duration
| order by LogonTime desc""", "table")
q("access", "acc-vpn-scanners", "Scanners on the VPN port, by country", NET + """
| where DvcAction == 'Deny'
| summarize Packets = count(), Sources = dcount(SrcIpAddr) by Country = toupper(SrcGeoCountry)
| top 15 by Packets""", "barchart")

# ------------------------------------------------------------------ Hunting (fixed 14 days for baselines)
D14 = 14 * 86400000
text("hunting", "## Hunting\nThese queries compare the last day with a 14-day baseline, so they ignore the time "
                "range selector. Expect legitimate telemetry in the results: they are leads, not alerts.")
q("hunting", "hunt-newdomains", "Domains seen for the first time in the last 24 hours", """let parent = (d: string) { strcat_array(array_slice(split(d, '.'), -2, -1), '.') };
let baseline = ASimDnsActivityLogs
    | where TimeGenerated between (ago(14d) .. ago(1d)) and EventProduct == 'Pi-hole'
    | distinct Parent = parent(DnsQuery);
""" + DNS + """
| where TimeGenerated > ago(1d) and DvcAction == 'Allow'
| extend Parent = parent(DnsQuery)
| join kind=leftanti baseline on Parent
| summarize Queries = count(), Clients = make_set(SrcIpAddr, 5), Sample = take_any(DnsQuery), FirstSeen = min(TimeGenerated) by Parent
| order by FirstSeen desc""", "table", width="100", fixed_ms=D14)
q("hunting", "hunt-beacon", "Beaconing: domains queried at very regular intervals", DNS + """
| where TimeGenerated > ago(1d)
| summarize Times = make_list(TimeGenerated, 2000), Queries = count() by SrcIpAddr, DnsQuery
| where Queries > 30
| mv-apply Times to typeof(datetime) on (
    order by Times asc
    | extend Delta = datetime_diff('second', Times, prev(Times))
    | where isnotnull(Delta)
    | summarize AvgDeltaSec = avg(Delta), StdDelta = stdev(Delta))
| extend Jitter = round(StdDelta / AvgDeltaSec, 2), AvgDeltaSec = round(AvgDeltaSec, 0)
| where AvgDeltaSec > 30 and Jitter < 0.2
| project SrcIpAddr, DnsQuery, Queries, AvgDeltaSec, Jitter
| order by Queries desc""", "table", fixed_ms=D14)
q("hunting", "hunt-dga", "Possible DNS tunneling or DGA", DNS + """
| where TimeGenerated > ago(1d)
| extend Parent = strcat_array(array_slice(split(DnsQuery, '.'), -2, -1), '.'), FirstLabel = tostring(split(DnsQuery, '.')[0])
| summarize UniqueNames = dcount(DnsQuery), MaxLabelLen = max(strlen(FirstLabel)), Queries = count() by SrcIpAddr, Parent
| where UniqueNames > 100 or MaxLabelLen > 40
| order by UniqueNames desc""", "table", fixed_ms=D14)
q("hunting", "hunt-doh", "Clients trying DNS-over-HTTPS (Pi-hole bypass)", """let doh = dynamic(['dns.google', 'cloudflare-dns.com', 'mozilla.cloudflare-dns.com', 'chrome.cloudflare-dns.com', 'dns.quad9.net', 'doh.opendns.com', 'dns.nextdns.io', 'use-application-dns.net']);
""" + DNS + """
| where DnsQuery in~ (doh)
| summarize Queries = count(), LastSeen = max(TimeGenerated) by SrcIpAddr, DnsQuery, DvcAction""", "table", fixed_ms=D14)
q("hunting", "hunt-rebinding", "Public names resolving to private IPs (DNS rebinding)", DNS + """
| where TimeGenerated > ago(1d) and EventOriginalType == 'forwarded'
| mv-expand Ip = split(DnsResponseName, ',') to typeof(string)
| where ipv4_is_private(Ip)
| summarize Queries = count() by DnsQuery, Ip, SrcIpAddr""", "table", fixed_ms=D14)
q("hunting", "hunt-ti", "Matches with threat intelligence (domains and SSH attackers)", """let domains = ThreatIntelIndicators
    | where IsActive and ValidUntil > now() and ObservableKey == 'domain-name:value'
    | distinct Indicator = tolower(ObservableValue);
let ips = ThreatIntelIndicators
    | where IsActive and ValidUntil > now() and ObservableKey == 'ipv4-addr:value'
    | distinct Indicator = ObservableValue;
union
    (ASimDnsActivityLogs | where TimeGenerated > ago(1d) and EventProduct == 'Pi-hole'
        | extend Indicator = tolower(DnsQuery) | join kind=inner domains on Indicator
        | summarize Hits = count(), Clients = make_set(SrcIpAddr, 5), LastSeen = max(TimeGenerated) by Indicator, Type = 'DNS query'),
    (ASimAuthenticationEventLogs | where TimeGenerated > ago(1d) and DvcHostname == 'raspberrypi' and EventResult == 'Failure'
        | extend Indicator = SrcIpAddr | join kind=inner ips on Indicator
        | summarize Hits = count(), Clients = make_set(TargetUsername, 5), LastSeen = max(TimeGenerated) by Indicator, Type = 'SSH attacker')
| order by Hits desc""", "table", width="100", fixed_ms=D14)

# ------------------------------------------------------------------ Pipeline health and cost
text("pipeline", "## Pipeline health and cost\nHeartbeat sent by the shipper every 5 minutes to `PiShipperHealth_CL`, "
                 "and the billed volume of each table.")
q("pipeline", "pipe-tiles", "", """PiShipperHealth_CL
| top 1 by TimeGenerated
| project pack_array(
    pack('Metric', 'Minutes since heartbeat', 'Value', round((now() - TimeGenerated) / 1m, 0)),
    pack('Metric', 'Lag (s)', 'Value', todouble(LagSec)),
    pack('Metric', 'Buffered events', 'Value', todouble(BufferedEvents)),
    pack('Metric', 'Send errors', 'Value', todouble(Errors)),
    pack('Metric', 'Uptime (h)', 'Value', round(UptimeSec / 3600.0, 1)),
    pack('Metric', 'pihole.log (MB)', 'Value', round(PiholeLogBytes / 1048576.0, 1)))
| mv-expand Row = Column1
| project Metric = tostring(Row.Metric), Value = todouble(Row.Value)""", "tiles", width="100", size=4, extra=tiles())
q("pipeline", "pipe-lag", "Shipper lag and buffer", """PiShipperHealth_CL
| project TimeGenerated, LagSec, BufferedEvents""", "timechart")
q("pipeline", "pipe-logsize", "pihole.log size (MB): drops at midnight mean rotation works", """PiShipperHealth_CL
| project TimeGenerated, PiholeLogMB = round(PiholeLogBytes / 1048576.0, 1)""", "timechart")
q("pipeline", "pipe-volume", "Billed volume per table and day (MB)", """union withsource = Table
    (ASimDnsActivityLogs | where EventProduct == 'Pi-hole'),
    (ASimAuthenticationEventLogs | where DvcHostname == 'raspberrypi'),
    (ASimNetworkSessionLogs | where DvcHostname == 'raspberrypi'),
    PiShipperHealth_CL
| summarize MB = round(sum(_BilledSize) / 1048576.0, 2) by Table, bin(TimeGenerated, 1d)""",
  "barchart", width="100", extra={"chartSettings": {"group": "Table", "createOtherGroup": 0}})
q("pipeline", "pipe-costdrivers", "DNS cost drivers: domains by billed size", """ASimDnsActivityLogs
| where EventProduct == 'Pi-hole'
| summarize Records = count(), MB = round(sum(_BilledSize) / 1048576.0, 2) by DnsQuery, Outcome = EventOriginalType
| top 20 by MB""", "table", width="100", extra=bars("MB"))

# ------------------------------------------------------------------ assemble
params = {"type": 9, "name": "parameters", "content": {"version": "KqlParameterItem/1.0", "parameters": [
    {"id": "p-time", "version": "KqlParameterItem/1.0", "name": "TimeRange", "label": "Time range", "type": 4,
     "isRequired": True, "value": {"durationMs": 86400000},
     "typeSettings": {"selectableValues": [{"durationMs": d} for d in
                                           (3600000, 14400000, 43200000, 86400000, 259200000, 604800000, 1209600000, 2592000000)]}},
    {"id": "p-client", "version": "KqlParameterItem/1.0", "name": "Client", "label": "DNS client", "type": 2,
     "isRequired": True, "multiSelect": True, "quote": "'", "delimiter": ",",
     "query": "ASimDnsActivityLogs\n| where EventProduct == 'Pi-hole'\n| summarize Queries = count() by SrcIpAddr\n| order by Queries desc\n| project value = SrcIpAddr, label = strcat(SrcIpAddr, ' (', Queries, ')')",
     "value": ["value::all"], "timeContext": {"durationMs": 86400000}, "timeContextFromParameter": "TimeRange",
     "typeSettings": {"additionalResourceOptions": ["value::all"], "selectAllValue": "*", "showDefault": False},
     "queryType": 0, "resourceType": WS},
    {"id": "p-tab", "version": "KqlParameterItem/1.0", "name": "Tab", "type": 1, "value": "dns",
     "isHiddenWhenLocked": True}]}}
tabs = {"type": 11, "name": "tabs", "content": {"version": "LinkItem/1.0", "style": "tabs", "links": [
    {"id": "l1", "cellValue": "Tab", "linkTarget": "parameter", "linkLabel": "Pi-hole DNS", "subTarget": "dns", "style": "link"},
    {"id": "l2", "cellValue": "Tab", "linkTarget": "parameter", "linkLabel": "SSH, sudo and VPN", "subTarget": "access", "style": "link"},
    {"id": "l3", "cellValue": "Tab", "linkTarget": "parameter", "linkLabel": "Hunting", "subTarget": "hunting", "style": "link"},
    {"id": "l4", "cellValue": "Tab", "linkTarget": "parameter", "linkLabel": "Pipeline and cost", "subTarget": "pipeline", "style": "link"}]}}
header = {"type": 1, "name": "header", "content": {"json":
    "# Raspberry Pi: Pi-hole, SSH and VPN\nData shipped by `pi_sentinel_shipper.py` through the Logs Ingestion API "
    "into the ASIM tables `ASimDnsActivityLogs`, `ASimAuthenticationEventLogs` and `ASimNetworkSessionLogs`, "
    "plus the heartbeat table `PiShipperHealth_CL`."}}
groups = [{"type": 12, "name": "group-" + t, "content": {"version": "NotebookGroup/1.0", "groupType": "editable",
                                                          "items": items_by_tab[t]},
           "conditionalVisibility": {"parameterName": "Tab", "comparison": "isEqualTo", "value": t}}
          for t in ("dns", "access", "hunting", "pipeline")]
workbook = {"version": "Notebook/1.0", "items": [header, params, tabs] + groups,
            "fallbackResourceIds": [], "fromTemplateId": "sentinel-UserWorkbook",
            "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json"}

if __name__ == "__main__":
    json.dump(workbook, open("raspberrypi-workbook.json", "w"), indent=2)
    json.dump([{"name": n, "query": qq, "fixed_ms": f} for n, qq, f in queries], open("queries.json", "w"), indent=2)
    print("items:", sum(len(v) for v in items_by_tab.values()), "queries:", len(queries))
