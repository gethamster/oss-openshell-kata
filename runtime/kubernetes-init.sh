#!/bin/sh
set -eu
# These mounts and credentials are inside the Kata VM, never node resources.
if grep -q ' /proc/sys ' /proc/mounts; then mount -o remount,rw /proc/sys; fi
if grep -q ' /sys/fs/cgroup ' /proc/mounts; then mount -o remount,rw /sys/fs/cgroup; fi
cp /run/guest-ssh/authorized_keys /etc/ssh/authorized_keys
cp /run/guest-ssh/host_key /etc/ssh/ssh_host_ed25519_key
chmod 644 /etc/ssh/authorized_keys
chmod 600 /etc/ssh/ssh_host_ed25519_key
mkdir -p /run/sshd /sandbox /var/log
# This launch's proxy CA: the host broker terminates TLS with it for the
# destinations it inspects and adds provider credentials there. Same layout as
# the local guest (src/network/mediation.rs install_guest_trust).
if [ -f /run/guest-ssh/openshell-ca.pem ]; then
  mkdir -p /etc/openshell-tls
  cp /run/guest-ssh/openshell-ca.pem /etc/openshell-tls/openshell-ca.pem
  system=
  for bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem /etc/ssl/cert.pem; do
    if [ -s "$bundle" ]; then system=$bundle; break; fi
  done
  { if [ -n "$system" ]; then cat "$system"; echo; fi; cat /etc/openshell-tls/openshell-ca.pem; } > /etc/openshell-tls/ca-bundle.pem
  chmod 644 /etc/openshell-tls/openshell-ca.pem /etc/openshell-tls/ca-bundle.pem
fi
# Proxy variables aid package tools and Docker; the external packet fence is authoritative.
if [ -n "${HTTP_PROXY:-}" ]; then
  printf 'SetEnv HTTP_PROXY=%s HTTPS_PROXY=%s NO_PROXY=localhost,127.0.0.1,::1 http_proxy=%s https_proxy=%s no_proxy=localhost,127.0.0.1,::1\n' "$HTTP_PROXY" "$HTTPS_PROXY" "$HTTP_PROXY" "$HTTPS_PROXY" > /etc/ssh/openshell-kata-env.conf
  mkdir -p /root/.docker /sandbox/.docker
  printf '{"proxies":{"default":{"httpProxy":"%s","httpsProxy":"%s","noProxy":"localhost,127.0.0.1,::1"}}}\n' "$HTTP_PROXY" "$HTTPS_PROXY" > /root/.docker/config.json
  cp /root/.docker/config.json /sandbox/.docker/config.json
  chown -R sandbox:sandbox /sandbox/.docker
else
  : > /etc/ssh/openshell-kata-env.conf
fi
chown sandbox:sandbox /sandbox
rm -f /var/run/docker.pid /var/run/docker.sock \
  /var/run/docker/containerd/containerd.pid /var/run/docker/containerd/containerd.sock
# A raw Docker disk reaches this VM as a virtio block device, so Docker can use
# overlay2. Format it only when it does not mount (first boot). Guests
# launched before the disk keep Docker data on the shared PVC, which needs VFS.
driver=vfs
if [ -b /dev/openshell-docker ]; then
  mkdir -p /var/lib/docker
  # ponytail: an unmountable disk is reformatted; it only holds the Docker cache.
  if ! mount -t ext4 /dev/openshell-docker /var/lib/docker 2>/dev/null; then
    mkfs.ext4 -q -F -L openshell-docker /dev/openshell-docker
    mount -t ext4 /dev/openshell-docker /var/lib/docker
  fi
  driver=overlay2
fi
dockerd --host=unix:///var/run/docker.sock --group=sandbox --storage-driver="$driver" > /var/log/docker.log 2>&1 &
exec /usr/sbin/sshd -D -e -f /etc/ssh/openshell-kata.conf
