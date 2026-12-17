# derpmap-to-lsrules.jq
#
# Converts the Tailscale DERP map into a Little Snitch .lsrules rule group,
# emitting one outgoing rule per (protocol, port) and one incoming rule per
# protocol, addressed by IP literal, for each process identity.
#
# Each rule covers every region, which keeps the file small. --arg per_region
# true emits a separate set of rules for each region instead: they allow the
# same traffic, but name the region in the notes and can be toggled per region.
#
# Incoming rules use `"ports": "any"`: for an incoming connection Little Snitch
# matches `ports` against the *local* port, which for Tailscale is not a fixed
# number, so the DERP/STUN port numbers cannot be used there. They are still
# restricted to the protocol, the DERP addresses and the Tailscale code IDs
# (never --arg process, which would open every listening service to those
# addresses). See https://help.obdev.at/littlesnitch6/concepts-rules
#
# --arg directions selects which directions are generated, as a comma-separated
# list of "outgoing" and "incoming" (default: both).
#
# STUN and incoming rules are constrained to the Tailscale code IDs; outgoing
# port 80 and port 443 rules use the general --arg process value (default "any").
#
# Usage:
#   curl -fsSL https://controlplane.tailscale.com/derpmap/default \
#     | jq -f derpmap-to-lsrules.jq \
#          --arg name "Tailscale DERP servers" \
#          --arg process any \
#     > tailscale-derp.lsrules
#
# --arg stun_processes overrides the STUN and incoming identities; it takes a
# comma-separated list and generates one rule per identity.
#
# A parallel set of `"process": "any"` + `"via": <code ID>` rules is also
# emitted. --arg via_scope selects which groups get them, as a comma-separated
# list of service tags -- "derp-443", "derp-80", "stun" -- or the keywords
# "all" (the default) and "none". For example:
#     --arg via_scope stun,derp-80
# "none" wins over every other value; "all" wins over individual tags.
# --arg via_processes overrides the identities used, taking a comma-separated
# list like --arg stun_processes.

# DERPNode.DERPPort: "If zero, 443 is used."
# DERPNode.STUNPort: "Zero means 3478. To disable STUN on this node, use -1."
# Both carry `json:",omitempty"`, so zero values are absent from the JSON.
def default_port($p): if . == null or . == 0 then $p else . end;

# DERPNode.IPv4 / .IPv6 are optional literals. The conventional string to
# disable a family is "none", so anything not address-shaped is discarded.
def is_ip:
  type == "string"
  and (test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$")
       or test("^[0-9A-Fa-f:]+:[0-9A-Fa-f:.]*$"));

def node_addresses: [ .IPv4, .IPv6 ] | map(select(is_ip));

# Per-node service list. `svc` is the machine-readable tag used to pick the
# process; `label` is the human-readable text used in the rule notes.
def services:
  [ (if (.STUNOnly // false) then empty
     else { svc: "derp-443",
            label: "DERP over port 443",
            protocol: "tcp",
            port: (.DERPPort | default_port(443)) }
     end),
    (if (.STUNPort // 0) == -1 then empty
     else { svc: "stun",
            label: "STUN",
            protocol: "udp",
            port: (.STUNPort | default_port(3478)) }
     end),
    (if ((.CanPort80 // false) and ((.STUNOnly // false) | not))
     then { svc: "derp-80",
            label: "DERP over port 80",
            protocol: "tcp",
            port: 80 }
     else empty
     end) ];

# Code IDs for the Tailscale apps, both Mac App Store and direct .pkg versions.
# These allow matching on the process regardless of path -- see:
# https://help.obdev.at/littlesnitch6/adv-lsrules-file-format#IDF

def tailscale_code_ids:
  [ "identifier.W5364U7YZB/io.tailscale.ipn.macos.network-extension",
    "identifier.W5364U7YZB/io.tailscale.ipn.macos",
    "identifier.W5364U7YZB/io.tailscale.ipn.macsys.network-extension",
    "identifier.W5364U7YZB/io.tailscale.ipn.macsys"
  ];

# Splits a comma-separated --arg value, trimming surrounding whitespace and
# discarding empty entries.
def split_arg:
  split(",")
  | map(sub("^\\s+"; "") | sub("\\s+$"; ""))
  | map(select(length > 0));

# Whether the current rule group is in scope for `via` rules. Input is the
# group (an array of service entries); $scope is the parsed --arg via_scope.
# Unrecognised tags simply match nothing.
def via_wanted($scope):
  (map(.svc) | unique) as $svcs
  | if ($scope | index("none")) then false
    elif ($scope | index("all")) then true
    else ([ $scope[] | select($svcs | index(.)) ] | length) > 0
    end;

($ARGS.named.process // "any") as $process
| (if (($ARGS.named.stun_processes // "") | length) == 0
   then tailscale_code_ids
   else ($ARGS.named.stun_processes | split_arg)
   end) as $stun_processes
| (if (($ARGS.named.via_processes // "") | length) == 0
   then tailscale_code_ids
   else ($ARGS.named.via_processes | split_arg)
   end) as $via_processes
| ((($ARGS.named.via_scope // "all") | split_arg)
   | if length == 0 then ["all"] else . end) as $via_scope
| ((($ARGS.named.directions // "") | split_arg)
   | if length == 0 then ["outgoing", "incoming"] else . end) as $directions
| (($ARGS.named.per_region // "false") == "true") as $per_region
| (if $per_region then " per region" else "" end) as $per
| ($ARGS.named.name // "Tailscale DERP servers") as $groupname
| {
    name: $groupname,
    description:
      ([ (if ($directions | index("outgoing"))
          then "Allows outgoing traffic to port 443 and STUN to every node in the Tailscale DERP map, plus port 80 for nodes advertising CanPort80. One rule per port\($per), addressed by IP literal."
          else empty end),
         (if ($directions | index("incoming"))
          then "Allows incoming TCP and UDP traffic from every node in the Tailscale DERP map, on any local port. One rule per protocol\($per), addressed by IP literal."
          else empty end),
         "STUN and incoming rules are constrained to the Tailscale code IDs. Generated from https://controlplane.tailscale.com/derpmap/default" ]
       | join(" ")),
    rules:
      [ (.Regions // {})
        | to_entries
        | sort_by(.value.RegionID // 0)
        | map(. as $region
              | ($region.value.RegionID // $region.key) as $rid
              | [ ($region.value.Nodes // [])[]
                  | (node_addresses) as $addrs
                  | select(($addrs | length) > 0)
                  | services[]
                  | { svc, label, protocol, port, addrs: $addrs,
                      region: "region \($rid) \($region.value.RegionCode // "?") / \($region.value.RegionName // "?")" } ])
        # One list of service entries per region, or a single combined list.
        | (if $per_region then .[] else (add // []) end) as $entries
        | ("outgoing", "incoming") as $dir
        | select($directions | index($dir))
        | $entries
        # Incoming rules cannot match on the remote port, so they are grouped
        # by protocol only and cover every local port.
        | (if $dir == "incoming" then group_by([.protocol])
           else group_by([.protocol, .port]) end)
        | sort_by([.[0].protocol, .[0].port])
        | .[]
        | (map(.addrs) | add | unique) as $remotes
        | (map(.label) | unique | join(" / ")) as $labels
        | (if $dir == "incoming" or (map(.svc) | index("stun")) then $stun_processes else [$process] end) as $procs
        | .[0] as $first
        | (if $dir == "incoming" then "any" else ($first.port | tostring) end) as $ports
        | (if $dir == "incoming" then "Incoming from " else "" end) as $prefix
        | ($remotes | join(",")) as $remote_str
        | (map(.region) | unique) as $regions
        | (if $per_region then $regions[0] else "\($regions | length) region(s)" end) as $scope
        | "\($scope), \($remotes | length) address(es)" as $where
        | ( ( $procs[]
              | { action: "allow",
                  process: .,
                  direction: $dir,
                  protocol: $first.protocol,
                  ports: $ports,
                  "remote-addresses": $remote_str,
                  notes: "\($prefix)\($labels): \($where)" } ),
            ( if via_wanted($via_scope)
              then ( $via_processes[]
                     | { action: "allow",
                         process: "any",
                         via: .,
                         direction: $dir,
                         protocol: $first.protocol,
                         ports: $ports,
                         "remote-addresses": $remote_str,
                         notes: "\($prefix)\($labels): \($where)" } )
              else empty
              end ) )
      ]
  }
