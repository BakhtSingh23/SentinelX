# SentinelX Zeek configuration: emit JSON logs for all 6 required log types.
@load base/frameworks/logging
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load base/protocols/ssh
@load base/frameworks/notice

# Emit JSON instead of TSV so the shared normalizer parses identically for live & PCAP replay.
redef LogAscii::use_json = T;

# Flush logs quickly so live lab detections appear within < 5 seconds.
redef Log::default_rotation_interval = 0secs;
redef Log::flush_interval = 1sec;

# Tighten TCP connection timeouts slightly for lab responsiveness.
redef tcp_inactivity_timeout = 10secs;
redef tcp_attempt_delay = 2secs;
redef udp_inactivity_timeout = 10secs;
redef icmp_inactivity_timeout = 10secs;

# Detect SYN-flood / scan notices natively too (notice.log).
@load policy/misc/scan
