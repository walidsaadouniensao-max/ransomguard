# SYNTHETIC TEST ONLY: writes Zeek SMB::FileInfo records directly from zeek_init.
# It does not read packets, contact Samba, or represent observed SMB traffic.
event zeek_init()
    {
    local ts = network_time();
    local id: conn_id = [$orig_h=192.0.2.10, $orig_p=50001/tcp,
                         $resp_h=192.0.2.20, $resp_p=445/tcp];
    Log::write(SMB::FILES_LOG, [$ts=ts, $uid="C-RG-TEST", $id=id,
        $action=SMB::FILE_WRITE, $path="\\\\lab\\share",
        $name="rg-test.txt", $size=12]);
    Log::write(SMB::FILES_LOG, [$ts=ts, $uid="C-RG-TEST", $id=id,
        $action=SMB::FILE_RENAME, $path="\\\\lab\\share",
        $name="rg-test-renamed.txt", $prev_name="rg-test.txt", $size=12]);
    Log::write(SMB::FILES_LOG, [$ts=ts, $uid="C-RG-TEST", $id=id,
        $action=SMB::FILE_DELETE, $path="\\\\lab\\share",
        $name="rg-test-renamed.txt", $size=12]);
    }
