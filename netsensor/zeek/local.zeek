# Owner: C. JSON logs plus the SMB and DNS analyzers.
@load policy/tuning/json-logs
@load base/protocols/smb
@load base/protocols/dns

# Zeek's stock SMB logged_file_actions omits FILE_WRITE. RansomGuard relies on
# write counts, so enable this event explicitly. Keep the stock rename/delete
# actions as well.
redef SMB::logged_file_actions += { SMB::FILE_WRITE };
