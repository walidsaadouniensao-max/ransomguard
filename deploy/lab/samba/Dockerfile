FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends samba && rm -rf /var/lib/apt/lists/* \
 && useradd -M -s /usr/sbin/nologin rgshare
COPY smb.conf /etc/samba/smb.conf
CMD ["sh", "-c", "chown rgshare:rgshare /srv/share && printf '%s\\n%s\\n' \"$SMB_PASSWORD\" \"$SMB_PASSWORD\" | smbpasswd -a -s rgshare && exec smbd --foreground --no-process-group --debug-stdout"]
