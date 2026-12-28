# Owner: C. JSON logs plus the SMB and DNS analyzers.
@load policy/tuning/json-logs
@load base/protocols/smb
@load base/protocols/dns

# Zeek's stock SMB logged_file_actions omits FILE_WRITE. RansomGuard relies on
# write counts, so enable this event explicitly. Keep the stock rename/delete
# actions as well.
redef SMB::logged_file_actions += { SMB::FILE_WRITE };

# On the machine that runs Samba, packets are captured before the network card fills in
# their checksum and splits them. Without these two lines Zeek drops them and logs no SMB.
redef ignore_checksums = T;
redef Pcap::snaplen = 65535;
