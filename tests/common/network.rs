//! Sample network records, with every column filled.

use std::{
    io::Write,
    net::{IpAddr, Ipv4Addr},
};

use flate2::{Compression, write::GzEncoder};
use giganto_client::ingest::network::{
    CaptureOrigin, Conn, DceRpc, DceRpcContext, Dns, DnsRecordData, DnsResourceRecord, Ftp,
    FtpCommand, FtpLogin, Http, Kerberos, Ldap, Ntlm, Rdp, Smb, Ssh, Tls,
};

pub fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Returns a capture origin with every column filled.
pub fn origin() -> CaptureOrigin {
    CaptureOrigin {
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan: Some(100),
        vlan: Some(20),
    }
}

pub fn conn() -> Conn {
    Conn {
        orig_addr: v4(10, 1, 2, 3),
        orig_port: 49152,
        resp_addr: "2001:db8::1".parse().unwrap(),
        resp_port: 443,
        proto: 6,
        conn_state: "SF".to_string(),
        start_time: 1_700_000_000_000_000_000,
        duration: 1_500_000_000,
        service: "http".to_string(),
        orig_bytes: 1200,
        resp_bytes: u64::MAX,
        orig_pkts: 10,
        resp_pkts: 12,
        orig_l2_bytes: 1500,
        resp_l2_bytes: 1_600,
        continued: true,
        orig_missed_bytes: 7,
        resp_missed_bytes: 95,
        origin: origin(),
    }
}

pub fn dns_record(data: DnsRecordData, ttl: u32) -> DnsResourceRecord {
    DnsResourceRecord {
        name: "example.com".to_string(),
        rtype: 0,
        class: 1,
        ttl,
        data,
    }
}

pub fn dns() -> Dns {
    Dns {
        orig_addr: v4(10, 0, 0, 5),
        orig_port: 53_000,
        resp_addr: v4(8, 8, 8, 8),
        resp_port: 53,
        proto: 17,
        start_time: 1,
        duration: 2,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 80,
        resp_l2_bytes: 120,
        query: "evil.example.com".to_string(),
        trans_id: 4660,
        rtt: 15,
        qclass: 1,
        qtype: 1,
        rcode: 0,
        aa_flag: true,
        tc_flag: false,
        rd_flag: true,
        ra_flag: false,
        ad_flag: false,
        cd_flag: false,
        answers: vec![
            dns_record(DnsRecordData::Address(v4(192, 0, 2, 1)), 300),
            dns_record(DnsRecordData::Address(v4(192, 0, 2, 2)), u32::MAX),
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
        origin: origin(),
    }
}

pub fn http() -> Http {
    Http {
        orig_addr: v4(192, 168, 1, 10),
        orig_port: 50_000,
        resp_addr: v4(203, 0, 113, 7),
        resp_port: 8080,
        proto: 6,
        start_time: 3,
        duration: 4,
        orig_pkts: 5,
        resp_pkts: 6,
        orig_l2_bytes: 700,
        resp_l2_bytes: 800,
        method: "POST".to_string(),
        host: "Example.COM:8080".to_string(),
        uri: "/a/./b/../c//%41dmin.php?x=%2e%2e".to_string(),
        referer: "http://ref.example/".to_string(),
        version: "1.1".to_string(),
        user_agent: "Mozilla/5.0 (rulec)".to_string(),
        request_len: 512,
        response_len: usize::MAX,
        status_code: 200,
        status_msg: "OK".to_string(),
        username: "alice".to_string(),
        password: "secret".to_string(),
        cookie: "session=1".to_string(),
        content_encoding: "gzip".to_string(),
        content_type: "application/x-www-form-urlencoded".to_string(),
        cache_control: "no-cache".to_string(),
        filenames: vec!["a.txt".to_string(), "b.exe".to_string()],
        mime_types: vec!["text/plain".to_string()],
        body: gzip(b"cmd=whoami&token=abc"),
        state: "done".to_string(),
        request_header_names: vec![
            "Host".to_string(),
            "user-agent".to_string(),
            "Cookie".to_string(),
            "X-Custom".to_string(),
            "Accept".to_string(),
            "Connection".to_string(),
            "Accept-Encoding".to_string(),
            "Accept-Language".to_string(),
            "Pragma".to_string(),
            "Referer".to_string(),
            "Content-Type".to_string(),
            "Content-Encoding".to_string(),
            "Cache-Control".to_string(),
            "HOST".to_string(),
        ],
        accept: "*/*".to_string(),
        connection: "keep-alive".to_string(),
        accept_encoding: "gzip, deflate".to_string(),
        accept_language: "en-US".to_string(),
        pragma: "no-cache".to_string(),
        file_sha256: vec!["a1".repeat(32), "b2".repeat(32)],
        omitted_files: 3,
        origin: origin(),
    }
}

pub fn tls() -> Tls {
    Tls {
        orig_addr: v4(10, 0, 0, 1),
        orig_port: 51_000,
        resp_addr: v4(198, 51, 100, 2),
        resp_port: 443,
        proto: 6,
        start_time: 7,
        duration: 8,
        orig_pkts: 9,
        resp_pkts: 10,
        orig_l2_bytes: 11,
        resp_l2_bytes: 12,
        server_name: "www.example.com".to_string(),
        alpn_protocol: "h2".to_string(),
        ja3: "771,4865-4866,0-23,29,0".to_string(),
        version: "TLSv1.3".to_string(),
        client_cipher_suites: vec![4865, 4866],
        client_extensions: vec![0, 23],
        cipher: 4865,
        extensions: vec![43, 51],
        ja3s: "771,4865,43-51".to_string(),
        serial: "01AB".to_string(),
        subject_country: "US".to_string(),
        subject_org_name: "Example Org".to_string(),
        subject_common_name: "www.example.com".to_string(),
        validity_not_before: 1_600_000_000,
        validity_not_after: 1_900_000_000,
        subject_alt_name: "www.example.com".to_string(),
        issuer_country: "US".to_string(),
        issuer_org_name: "Example CA".to_string(),
        issuer_org_unit_name: "Issuing".to_string(),
        issuer_common_name: "Example CA R1".to_string(),
        last_alert: 0,
        ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1".to_string(),
        origin: origin(),
    }
}

pub fn ssh() -> Ssh {
    Ssh {
        orig_addr: v4(10, 0, 0, 9),
        orig_port: 52_000,
        resp_addr: v4(10, 0, 0, 22),
        resp_port: 22,
        proto: 6,
        start_time: 13,
        duration: 14,
        orig_pkts: 15,
        resp_pkts: 16,
        orig_l2_bytes: 17,
        resp_l2_bytes: 18,
        client: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3".to_string(),
        server: "SSH-1.99-Cisco-1.25".to_string(),
        cipher_alg: "aes128-ctr".to_string(),
        mac_alg: "hmac-sha2-256".to_string(),
        compression_alg: "none".to_string(),
        kex_alg: "curve25519-sha256".to_string(),
        host_key_alg: "ssh-ed25519".to_string(),
        hassh_algorithms: "curve25519-sha256;aes128-ctr;hmac-sha2-256;none".to_string(),
        hassh: "ec7378c1a92f5a8dde7e8b7a1ddf33d1".to_string(),
        hassh_server_algorithms: "curve25519-sha256;aes128-ctr;hmac-sha2-256;none".to_string(),
        hassh_server: "b12d2871a1189eff20364cf5333619ee".to_string(),
        client_shka: "ssh-ed25519".to_string(),
        server_shka: "ssh-ed25519".to_string(),
        origin: origin(),
    }
}

/// Returns a record of `$kind` with the connection columns and `origin`
/// filled, and the given columns.
macro_rules! network_record {
    ($kind:ident { $($column:ident: $value:expr),* $(,)? }) => {
        $kind {
            orig_addr: v4(10, 0, 0, 7),
            orig_port: 50_100,
            resp_addr: "2001:db8::7".parse().unwrap(),
            resp_port: 4_000,
            proto: 6,
            start_time: 21,
            duration: 22,
            orig_pkts: 23,
            resp_pkts: 24,
            orig_l2_bytes: 25,
            resp_l2_bytes: u64::MAX,
            $($column: $value,)*
            origin: origin(),
        }
    };
}

pub fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

pub fn smb() -> Smb {
    network_record!(Smb {
        command: 5,
        path: r"\\files\share".to_string(),
        service: "A:".to_string(),
        file_name: "report.docx".to_string(),
        file_size: 4096,
        resource_type: 1,
        fid: [1; 16],
        create_time: 1,
        access_time: 2,
        write_time: 3,
        change_time: 4,
        dialect: 0x0311,
        status: 0xc000_0022,
        session_id: 5,
        tree_id: 6,
        user: "alice".to_string(),
        domain: "CORP".to_string(),
        desired_access: 7,
        create_disposition: 1,
        create_action: 1,
        read_bytes: 8,
        write_bytes: 9,
        new_file_name: "renamed.docx".to_string(),
        deleted: true,
        encrypted: true,
        continued: true,
        previous_session_id: 10,
        server_guid: [2; 16],
        min_write_offset: 17,
        set_file_size: 23,
        rename_replaces: true,
        create_options: 31,
        file_attributes: 37,
        server_flags: 41,
    })
}

pub fn rdp() -> Rdp {
    network_record!(Rdp {
        cookie: "mstshash=admin".to_string(),
    })
}

pub fn ldap() -> Ldap {
    network_record!(Ldap {
        message_id: 11,
        version: 3,
        opcode: strings(&["bind", "search"]),
        result: strings(&["invalidCredentials", "success"]),
        diagnostic_message: strings(&["80090308", ""]),
        object: strings(&["cn=admin,dc=corp", "dc=corp"]),
        argument: strings(&["simple secret", "(uid=*)"]),
        times: vec![1, 2],
        omitted_operations: 12,
    })
}

pub fn kerberos() -> Kerberos {
    network_record!(Kerberos {
        client_time: 1,
        server_time: 2,
        error_code: 25,
        client_realm: "CLIENT.CORP".to_string(),
        cname_type: 1,
        cname: strings(&["alice", "admin"]),
        realm: "CORP".to_string(),
        sname_type: 2,
        sname: strings(&["krbtgt", "CORP"]),
        msg_type: 13,
        preauth: 2,
        req_etypes: vec![18, 17],
        enc_part_etype: Some(18),
        ticket_etype: Some(23),
    })
}

pub fn ntlm() -> Ntlm {
    network_record!(Ntlm {
        protocol: "smb".to_string(),
        username: "bob".to_string(),
        hostname: "WS01".to_string(),
        domainname: "CORP".to_string(),
        success: "GSS API/SPNEGO Reject".to_string(),
    })
}

/// The endpoint mapper's interface, as the packet holds it.
pub const EPMAPPER: u128 = 0x0883_AFE1_1F5D_C911_91A4_0800_2B14_A0FA;
/// The service control manager's interface, as the packet holds it.
pub const SVCCTL: u128 = 0x81BB_7A36_4498_F135_AD32_98F0_3800_1003;

pub fn context(id: u16, abstract_syntax: u128) -> DceRpcContext {
    DceRpcContext {
        id,
        abstract_syntax,
        abstract_major: 3,
        abstract_minor: 0,
        transfer_syntax: 0x045D_888A_EB1C_C911_9FE8_0800_2B10_4860,
        transfer_major: 2,
        transfer_minor: 0,
        acceptance: 0,
        reason: 0,
    }
}

pub fn dce_rpc_with(context: Vec<DceRpcContext>, request: &[&str]) -> DceRpc {
    network_record!(DceRpc {
        context: context,
        request: strings(request),
        omitted_contexts: 13,
        omitted_requests: 14,
        pipe: r"\\host\pipe\srvsvc".to_string(),
        session_id: 43,
        fid: [0x12; 16],
        server_guid: [0xab; 16],
    })
}

pub fn dce_rpc() -> DceRpc {
    dce_rpc_with(vec![context(0, EPMAPPER)], &["0:3"])
}

pub fn ftp_command(command: &str, reply_code: &str, file: &str, file_size: u64) -> FtpCommand {
    FtpCommand {
        command: command.to_string(),
        reply_code: reply_code.to_string(),
        reply_msg: "Transfer complete".to_string(),
        data_passive: true,
        data_orig_addr: v4(10, 0, 0, 7),
        data_resp_addr: v4(10, 0, 0, 8),
        data_resp_port: 20,
        file: file.to_string(),
        file_size,
        file_id: "F1".to_string(),
        time: 15,
        file_sha256: "a1".repeat(32),
        user: "command-user".to_string(),
    }
}

pub fn ftp_login(time: i64, user: &str, reply_code: &str) -> FtpLogin {
    FtpLogin {
        time,
        user: user.to_string(),
        reply_code: reply_code.to_string(),
    }
}

pub fn ftp() -> Ftp {
    network_record!(Ftp {
        user: "carol".to_string(),
        password: "hunter2".to_string(),
        commands: vec![
            ftp_command("RETR", "226", "a.txt", 10),
            ftp_command("STOR", "550", "", u64::MAX),
        ],
        part: 2,
        logins: vec![
            ftp_login(16, "login-user", "530"),
            ftp_login(17, "carol", "230"),
        ],
        omitted_logins: 18,
    })
}
