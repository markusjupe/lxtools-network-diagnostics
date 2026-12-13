Summary: TMOS Network Diagnostics - iApps LX package for F5 BIG-IP
Name: %{_name}
Version: %{_version}
Release: %{_release}
BuildArch: noarch
Group: Development/Tools
License: Copyright Markus Jupe - for lab / debug use only
Packager: Markus Jupe
Vendor: Community (not an F5 product)

# BIG-IP uses rpm 4.11 (CentOS 7 base): no zstd payload, no build-id links
%define _binary_payload w9.gzdio
%define _source_payload w9.gzdio
%define _binary_filedigest_algorithm 8
%define _build_id_links none
%define __os_install_post %{nil}
%define debug_package %{nil}

%description
Network diagnostics UI for F5 BIG-IP: ping, latency & jitter, path MTU,
traceroute (ICMP/UDP/TCP), DNS (dig, resolver comparison), TCP port test,
HTTP(S) timing (curl), TLS / certificate check (openssl s_client),
connection table and top talkers (tmsh show sys connection) and NTP sync status,
with selectable source self IP / interface and route domain.
Commands run via /mgmt/tm/util/bash with the caller's own session.
Authored by Markus Jupe. For lab / debug use only.

%define APP_DIR /var/config/rest/iapps/%{name}

%prep

%build

%install
rm -rf $RPM_BUILD_ROOT
mkdir -p $RPM_BUILD_ROOT%{APP_DIR}
cp -r %{main}/src/* $RPM_BUILD_ROOT%{APP_DIR}/

%clean
rm -rf $RPM_BUILD_ROOT

%files
%defattr(-,root,root)
%{APP_DIR}
