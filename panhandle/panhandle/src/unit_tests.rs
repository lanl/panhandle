#[cfg(test)]
mod tests {
    use std::{path::PathBuf, sync::Arc};

    use clap::Parser;
    use panhandle_common::*;

    use crate::{
        helpers::*, input_configs::*, monitor_cpu_usage::*, monitor_gpu_usage::*,
        monitor_io_usage::*, monitor_network_usage::*, monitor_process_bounds::*,
        procfs_helpers::*,
    };
    use panhandle::config::PanhandleConfig;

    // test that valid config files are being loaded correctly into the ConfigArgs struct
    #[tokio::test]
    async fn test_load_config_args_valid() {
        // test when all bools are turned on
        let expected_all_bools = ConfigArgs {
            bash: true,
            debug: true,
            syscall_execve: true,
            json: true,
            verbose: true,
            zsh: true,
            quiet: true,
            shells: true,
            socket: true,
            io: true,
            cpu: true,
            gpu: true,
            memory: true,
            bound: true,
            ..Default::default()
        };

        let all_bools_yaml = String::from("../../test-configs/all-bools.yaml");
        let all_bools_json = String::from("../../test-configs/all-bools.json");

        // assert that config loaded all bools correctly
        assert_eq!(
            Ok(expected_all_bools.clone()),
            load_config_args(all_bools_yaml).await
        );
        assert_eq!(
            Ok(expected_all_bools),
            load_config_args(all_bools_json).await
        );

        // test the default config
        let expected_default = ConfigArgs {
            shells: true,
            syscall_execve: true,
            exclude_min_uid: Some(0),
            json: true,
            output: Some(vec![
                OutputConfig::File {
                    file: PathBuf::from("/var/log/panhandle/panhandle.log"),
                },
                OutputConfig::Syslog {
                    syslog: Some(Some("hpcsyslog.lanl.gov:514/tcp".to_string())),
                },
            ]),
            ..Default::default()
        };

        let default_yaml = String::from("../../test-configs/default.yaml");
        let default_json = String::from("../../test-configs/default.json");

        // assert that config loaded defaults correctly
        assert_eq!(
            Ok(expected_default.clone()),
            load_config_args(default_yaml).await
        );
        assert_eq!(Ok(expected_default), load_config_args(default_json).await);

        // test all non_bool fields get loaded correctly
        let expected_non_bools = ConfigArgs {
            verbose: true,
            exclude_min_uid: Some(0),
            exclude_max_uid: Some(23),
            memory_faults: Some(100),
            executables: Some(vec![
                String::from("/path1/user1"),
                String::from("/path2/something/files"),
                String::from("/path3/somewhere"),
            ]),
            pid_list: Some(vec![1, 2, 3]),
            include_uid: Some(vec![String::from("uid1")]),
            poll: Some(5),
            syscalls: Some(vec![String::from("open"), String::from("openat")]),
            block_paths: Some(vec![String::from("/usr/bin/su")]),
            comm_allow: Some(vec![String::from("bash"), String::from("zsh")]),
            output: Some(vec![OutputConfig::Syslog {
                syslog: Some(Some("hpcsyslog.lanl.gov:514/tcp".to_string())),
            }]),
            ..Default::default()
        };

        let non_bools_yaml = String::from("../../test-configs/non-bools.yaml");
        let non_bools_json = String::from("../../test-configs/non-bools.json");

        // assert that config loaded non_bools correctly
        assert_eq!(
            Ok(expected_non_bools.clone()),
            load_config_args(non_bools_yaml).await
        );
        assert_eq!(
            Ok(expected_non_bools),
            load_config_args(non_bools_json).await
        );
    }

    // test that invalid config files receive the correct errors
    #[tokio::test]
    async fn test_load_config_args_invalid() {
        // test file not found error
        let nonexistent_file = "nonexistent.yaml";
        let expected_error = Err(format!("Config file not found: {}", nonexistent_file));
        assert_eq!(
            expected_error,
            load_config_args(nonexistent_file.to_string()).await
        );

        // test invalid json error
        let invalid_json = "../../test-configs/invalid.json";
        let expected_error = "Invalid JSON config";
        match load_config_args(invalid_json.to_string()).await {
            Ok(_) => panic!("load_config_args should not return Ok for invalid JSON"),
            Err(returned_error) => assert!(returned_error.contains(expected_error)),
        }

        // test invalid yaml error
        let invalid_yaml = "../../test-configs/invalid.yaml";
        let expected_error = "Invalid YAML config";
        match load_config_args(invalid_yaml.to_string()).await {
            Ok(_) => panic!("load_config_args should not return Ok for invalid YAML"),
            Err(returned_error) => assert!(returned_error.contains(expected_error)),
        }

        // test unsupported config error
        let xml_file = "../../test-configs/invalid.xml";
        let expected_error = "Unsupported config type";
        match load_config_args(xml_file.to_string()).await {
            Ok(_) => {
                panic!("load_config_args should not return Ok for unsupported config extension")
            }
            Err(returned_error) => assert!(returned_error.contains(expected_error)),
        }
    }

    // test config files at the edges of what serde will accept: an empty file, a file
    // with unknown fields (ConfigArgs uses deny_unknown_fields), and a partial config
    // where unset fields fall back to their defaults
    #[tokio::test]
    async fn test_load_config_args_edge_cases() {
        // an empty config file parses as an empty document and yields all defaults,
        // consistent with how unset fields fall back to their defaults
        let empty_yaml = "../../test-configs/empty.yaml";
        assert_eq!(
            Ok(ConfigArgs::default()),
            load_config_args(empty_yaml.to_string()).await
        );

        // a config file with a field ConfigArgs doesn't declare must be rejected
        let unknown_yaml = "../../test-configs/unknown-field.yaml";
        match load_config_args(unknown_yaml.to_string()).await {
            Ok(_) => panic!("load_config_args should not return Ok for an unknown config field"),
            Err(returned_error) => assert!(
                returned_error.contains("Invalid YAML config"),
                "unexpected error: {}",
                returned_error
            ),
        }

        // a partial config only sets what it declares; everything else keeps defaults
        let partial_json = "../../test-configs/partial.json";
        let expected = ConfigArgs {
            verbose: true,
            exclude_min_uid: Some(1000),
            ..Default::default()
        };
        assert_eq!(
            Ok(expected),
            load_config_args(partial_json.to_string()).await
        );
    }

    // test that two valid ConfigArgs and RawArgs structs are merged correctly according to the logic that cli args should overwrite config args
    #[tokio::test]
    async fn test_merge_args_valid() {
        // Make sure that config bools come through as true even when no cli is provided
        let config = ConfigArgs {
            bash: true,
            debug: true,
            syscall_execve: true,
            json: true,
            verbose: true,
            zsh: true,
            quiet: true,
            shells: true,
            socket: true,
            cpu: true,
            gpu: true,
            memory: true,
            io: true,
            ..Default::default()
        };

        // equivalent to no cli arguments being provided
        let cli = RawArgs {
            ..Default::default()
        };

        // expected args after merging config and empty cli
        let expected_merged_args = RawArgs {
            bash: true,
            debug: true,
            syscall_execve: true,
            json: true,
            verbose: true,
            zsh: true,
            quiet: true,
            shells: true,
            socket: true,
            cpu: true,
            gpu: true,
            memory: true,
            io: true,
            ..Default::default()
        };

        assert_eq!(expected_merged_args, merge_args(cli, config).await);

        // General test for more complex merge logic, output/syslog should be overwritten, output/file should persist, bash should be true as specified in cli
        let config = ConfigArgs {
            shells: true,
            syscall_execve: true,
            exclude_min_uid: Some(0),
            json: true,
            output: Some(vec![
                OutputConfig::File {
                    file: PathBuf::from("/var/log/panhandle/panhandle.log"),
                },
                OutputConfig::Syslog {
                    syslog: Some(Some("hpcsyslog.lanl.gov:514/tcp".to_string())),
                },
            ]),
            ..Default::default()
        };

        // overwrite syslog option to be "unix", this assumes user wants to keep file option the same, so they did not mention it in cli
        let cli = RawArgs {
            bash: true,
            output: Some(OutputCommand::Output {
                file: None,
                http: None,
                syslog: Some(Some("unix".to_string())),
            }),
            ..Default::default()
        };

        // bash was specified in cli, so it should be true, while others specified in config should remain true
        // file was not respecified, so its config version should persist
        // syslog was respecified, so its value should go from "hpcsyslog.lanl.gov:514/tcp"->"unix"
        let expected = RawArgs {
            bash: true,
            shells: true,
            syscall_execve: true,
            exclude_min_uid: Some(0),
            json: true,
            output: Some(OutputCommand::Output {
                file: Some(PathBuf::from("/var/log/panhandle/panhandle.log")),
                http: None,
                syslog: Some(Some("unix".to_string())),
            }),
            ..Default::default()
        };

        assert_eq!(expected, merge_args(cli, config).await);
    }

    // test that valid syslog addresses return as Ok. Uses "localhost" plus a locally
    // bound ephemeral port rather than any real remote syslog server, so this doesn't
    // depend on LANL-internal infrastructure (or any network access at all) being
    // reachable from wherever the test suite runs.
    #[tokio::test]
    async fn test_syslog_valid() {
        // kept alive for the duration of the test so the TCP-reachability check below
        // has something real to connect to
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let valid_addr_tcp = format!("localhost:{port}/tcp");
        // UDP is connectionless, so validate_syslog never actually probes reachability
        // for it -- only DNS resolution of the hostname matters, so no listener is
        // needed here
        let valid_addr_udp = "localhost:9/udp";
        let valid_local1 = "unix";
        let valid_local2 = "/dev/log";

        assert!(validate_syslog(&valid_addr_tcp).await.is_ok());
        assert!(validate_syslog(valid_addr_udp).await.is_ok());
        assert!(validate_syslog(valid_local1).await.is_ok());
        assert!(validate_syslog(valid_local2).await.is_ok());

        drop(listener);
    }

    // test that invalid syslog arguments receive the correct errors. Like
    // test_syslog_valid, this avoids depending on any real remote host.
    #[tokio::test]
    async fn test_syslog_invalid() {
        // a hostname that doesn't resolve is accepted (only a startup warning): ".invalid"
        // is a reserved TLD (RFC 2606) guaranteed to never resolve
        let addr_invalid_hostname = "nonexistent-host.invalid:514/tcp";
        assert_eq!(
            Ok(addr_invalid_hostname),
            validate_syslog(addr_invalid_hostname).await
        );
        assert!(
            syslog_startup_warning(addr_invalid_hostname)
                .await
                .is_some_and(|w| w.contains("does not resolve"))
        );

        // a TCP server that isn't listening is accepted too, with a warning
        let closed_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        }; // listener dropped here, so the port is no longer bound
        let addr_invalid_port = format!("localhost:{closed_port}/tcp");
        assert!(validate_syslog(&addr_invalid_port).await.is_ok());
        assert!(
            syslog_startup_warning(&addr_invalid_port)
                .await
                .is_some_and(|w| w.contains("not reachable"))
        );

        // a malformed host:port is still rejected
        for bad in ["syslog.example.com/tcp", ":514/udp", "host:notaport/tcp"] {
            assert!(validate_syslog(bad).await.is_err(), "{bad}");
        }

        // test general syslog error
        let addr_invalid_general = "something_invalid/tc";
        let expected_invalid_general = Err(format!(
            "\nSYSLOG: Invalid syslog argument '{}' provided. \
            \nUSAGE:\n  Local syslog message output: --syslog /dev/log or --syslog unix or --syslog \
            \n  Remote syslog message output: --syslog <hostname>:<port>/tcp or /udp",
            addr_invalid_general
        ));
        assert_eq!(
            expected_invalid_general,
            validate_syslog(addr_invalid_general).await
        );
    }

    // test that a valid url receives an Ok
    #[tokio::test]
    async fn test_url_valid() {
        let url_valid = "http://localhost:4319/raw-audit";
        assert!(validate_url(url_valid).await.is_ok());
    }

    // test that an invalid url receives an error
    #[tokio::test]
    async fn test_url_invalid() {
        let url_invalid = "www.invalid.com";
        assert!(validate_url(url_invalid).await.is_err());
    }

    // test the url validation edge cases: schemes other than http, empty input,
    // scheme-less input, and a missing host all behave as expected
    #[tokio::test]
    async fn test_url_edge_cases() {
        // https is accepted alongside http
        assert!(validate_url("https://example.com").await.is_ok());
        // only http and https are accepted
        assert!(validate_url("ftp://example.com").await.is_err());
        // empty input is rejected
        assert!(validate_url("").await.is_err());
        // a scheme-less hostname is not a valid absolute URL
        assert!(validate_url("example.com").await.is_err());
        // "http://" has no host component
        assert!(validate_url("http://").await.is_err());
        // a protocol-relative URL is not absolute either
        assert!(validate_url("//example.com/path").await.is_err());
    }

    // test that output_needs correctly determines which of plain_string/json_string
    // output_message will actually use, for every meaningfully distinct combination of
    // output channel flags
    #[test]
    fn test_output_needs() {
        // no output channels, no debug: only the plain terminal log is used
        assert_eq!(output_needs(false, false, false, false), (true, false));
        // no output channels, debug on: the terminal log always uses the json form when debug
        assert_eq!(output_needs(false, false, false, true), (false, true));
        // http on, non-json: http uses plain, terminal (non-debug) uses plain
        assert_eq!(output_needs(true, false, false, false), (true, false));
        // http on, json requested: http and the terminal (non-debug) both use json
        assert_eq!(output_needs(true, false, true, false), (false, true));
        // http on, json requested, debug on: plain is unused by either channel now
        assert_eq!(output_needs(true, false, true, true), (false, true));
        // syslog behaves the same as http for channel selection
        assert_eq!(output_needs(false, true, false, false), (true, false));
        // json_output with no channel enabled: the terminal (non-debug) now needs json,
        // since --json applies to the terminal log as well
        assert_eq!(output_needs(false, false, true, false), (false, true));
        // json_output with no channel enabled but debug on: only the debug terminal path
        // needs json
        assert_eq!(output_needs(false, false, true, true), (false, true));
    }

    // test that output_message with neither http nor syslog enabled needs no HTTP
    // client and never touches the network -- it only logs and returns
    #[tokio::test]
    async fn test_output_message_no_channels_noop() {
        let hostname = Arc::new("node1".to_string());
        let syslog_address = Arc::new(String::new());
        let global_url = Arc::new(String::new());
        let plain = "plain text".to_string();
        let json = "{\"a\":1}".to_string();

        output_message(
            &false,
            &false,
            &hostname,
            &syslog_address,
            &global_url,
            &true,
            &plain,
            &json,
            None,
            &false,
        )
        .await;
        output_message(
            &false,
            &false,
            &hostname,
            &syslog_address,
            &global_url,
            &false,
            &plain,
            &json,
            None,
            &true,
        )
        .await;
    }

    // test that send_http_post rejects a syntactically invalid URL without ever
    // attempting a connection (reqwest fails at request build time)
    #[tokio::test]
    async fn test_send_http_post_invalid_url_errors() {
        let client = reqwest::Client::new();
        let url = Arc::new("not a url".to_string());
        let body = Arc::new("payload".to_string());

        assert!(
            send_http_post(&client, &url, &body, &false, &false)
                .await
                .is_err()
        );
    }

    // test that send_syslog delivers a plaintext message over UDP to a loopback listener
    // -- the full round trip through the syslog formatter and writer. send_syslog uses
    // block_in_place internally, which requires the multi-threaded runtime (matching
    // production's #[tokio::main], which uses it too since rt-multi-thread is enabled).
    #[tokio::test(flavor = "multi_thread")]
    async fn test_send_syslog_udp_loopback() {
        use std::net::UdpSocket;

        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind loopback UDP socket");
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("set read timeout");
        let port = socket.local_addr().expect("local addr").port();
        let syslog_address = Arc::new(format!("127.0.0.1:{}/udp", port));
        let message = Arc::new("panhandle udp test message".to_string());
        let hostname = "testhost".to_string();

        let result = send_syslog(&hostname, &message, &syslog_address, &false, &false).await;
        assert!(result.is_ok());

        let mut buf = [0u8; 2048];
        let (len, _src) = socket.recv_from(&mut buf).expect("receive syslog datagram");
        let received = String::from_utf8_lossy(&buf[..len]);
        assert!(
            received.contains("panhandle udp test message"),
            "syslog datagram should carry the message, got: {received}"
        );
    }

    // test that read_ring_item correctly reconstructs a POD struct from its raw bytes,
    // the same way it reconstructs Readline/ExecveEvent from a ring buffer item
    #[test]
    fn test_read_ring_item_roundtrip() {
        #[repr(C)]
        #[derive(Copy, Clone, PartialEq, Debug)]
        struct TestEvent {
            a: u32,
            b: u64,
            c: [u8; 4],
        }

        let original = TestEvent {
            a: 42,
            b: 123_456_789,
            c: [1, 2, 3, 4],
        };
        // SAFETY: reinterpreting a repr(C) Copy struct as its own raw bytes for the test
        let bytes: &[u8] = unsafe {
            core::slice::from_raw_parts(
                &original as *const TestEvent as *const u8,
                core::mem::size_of::<TestEvent>(),
            )
        };

        // SAFETY: bytes was constructed directly from a TestEvent of the same size above
        let reconstructed: TestEvent = unsafe { read_ring_item(bytes) };
        assert_eq!(original, reconstructed);
    }

    // ring buffer items can be larger than size_of::<T>() (e.g. alignment padding); the
    // struct should be read from the front regardless of trailing bytes
    #[test]
    fn test_read_ring_item_ignores_trailing_bytes() {
        #[repr(C)]
        #[derive(Copy, Clone, PartialEq, Debug)]
        struct TestEvent {
            a: u32,
        }

        let original = TestEvent { a: 7 };
        // SAFETY: reinterpreting a repr(C) Copy struct as its own raw bytes for the test
        let mut bytes: Vec<u8> = unsafe {
            core::slice::from_raw_parts(
                &original as *const TestEvent as *const u8,
                core::mem::size_of::<TestEvent>(),
            )
        }
        .to_vec();
        bytes.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);

        // SAFETY: bytes starts with a valid TestEvent's bytes, followed by extra padding
        let reconstructed: TestEvent = unsafe { read_ring_item(&bytes) };
        assert_eq!(original, reconstructed);
    }

    // A producer can keep a ring readable indefinitely, so a drain must stop at its
    // event bound instead of accumulating until the ring happens to be empty.
    #[test]
    fn ring_batch_stops_at_event_limit_for_endless_source() {
        let mut offered = 0u64;
        let (events, batch_full) = drain_ring_batch::<u64>(|| {
            offered += 1;
            Some((core::mem::size_of::<u64>(), Some(offered)))
        });
        assert!(batch_full);
        assert_eq!(offered as usize, RING_BATCH_MAX_EVENTS);
        assert_eq!(events.len(), RING_BATCH_MAX_EVENTS);
        assert_eq!(events[0], 1);
    }

    #[test]
    fn ring_batch_stops_at_byte_limit_for_endless_source() {
        #[derive(Clone, Copy)]
        struct EightKiB([u8; 8192]);
        let (events, batch_full) = drain_ring_batch::<EightKiB>(|| {
            Some((core::mem::size_of::<EightKiB>(), Some(EightKiB([0; 8192]))))
        });
        assert!(batch_full);
        assert_eq!(events.len(), RING_BATCH_MAX_BYTES / 8192);
        assert_eq!(events[0].0.len(), 8192);
    }

    #[test]
    fn ring_batch_bounds_invalid_items_too() {
        let (events, batch_full) = drain_ring_batch::<u64>(|| Some((0, None)));
        assert!(batch_full);
        assert!(events.is_empty());
    }

    #[test]
    fn ring_batch_counts_invalid_item_bytes_toward_the_limit() {
        let mut offered = 0;
        let (events, batch_full) = drain_ring_batch::<u64>(|| {
            offered += 1;
            Some((RING_BATCH_MAX_BYTES, None))
        });
        assert!(batch_full);
        assert!(events.is_empty());
        assert_eq!(offered, 1, "raw bytes of invalid items are bounded too");
    }

    #[test]
    fn ring_batch_reports_a_drained_source_as_not_full() {
        let mut items = vec![(8, Some(1u64)), (8, Some(2))].into_iter();
        let (events, batch_full) = drain_ring_batch::<u64>(|| items.next());
        assert!(!batch_full);
        assert_eq!(events, vec![1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn readable_error_backoff_counts_and_stops_at_the_limit() {
        let err = std::io::Error::new(std::io::ErrorKind::WouldBlock, "not readable");
        let mut consecutive = 0;
        assert!(readable_error_backoff("test", &err, &mut consecutive).await);
        assert_eq!(consecutive, 1);

        consecutive = MAX_CONSECUTIVE_READABLE_ERRORS - 1;
        assert!(!readable_error_backoff("test", &err, &mut consecutive).await);
        assert_eq!(consecutive, MAX_CONSECUTIVE_READABLE_ERRORS);

        consecutive = u32::MAX;
        assert!(!readable_error_backoff("test", &err, &mut consecutive).await);
        assert_eq!(consecutive, u32::MAX, "the error count saturates");
    }

    // test that calc_delta distinguishes "never observed this value before" from
    // "previously observed as exactly 0", so the first sample after monitoring starts
    // doesn't report a delta spanning the process/system's entire lifetime
    #[test]
    fn test_calc_delta() {
        // no prior observation: must not compute a delta against an implicit 0 baseline
        assert_eq!(calc_delta(1_000_000_000, None), 0);
        assert_eq!(calc_delta(0, None), 0);
        // normal case: delta against a real prior observation
        assert_eq!(calc_delta(100, Some(40)), 60);
        // no change since last observation
        assert_eq!(calc_delta(50, Some(50)), 0);
        // counter went backwards (e.g. PID reuse observed a lower value): saturates to 0
        // rather than underflowing
        assert_eq!(calc_delta(100, Some(150)), 0);
    }

    // test the per-PID CPU% formula: 100% = one core fully busy for the whole interval
    #[test]
    fn test_calc_cpu_percent() {
        assert_eq!(calc_cpu_percent(1_000_000_000, 1_000_000_000), 100.0);
        assert_eq!(calc_cpu_percent(500_000_000, 1_000_000_000), 50.0);
        assert_eq!(calc_cpu_percent(0, 1_000_000_000), 0.0);
        // multi-threaded processes can exceed 100% (200% = fully using two cores)
        assert_eq!(calc_cpu_percent(2_000_000_000, 1_000_000_000), 200.0);
        // a zero interval must not divide-by-zero or panic
        assert_eq!(calc_cpu_percent(1_000_000_000, 0), 0.0);
    }

    // test the system-wide CPU% formula: normalized 0-100% across all cores
    #[test]
    fn test_calc_system_cpu_percent() {
        // 1 of 4 cores fully busy for the whole interval => 25%
        assert_eq!(
            calc_system_cpu_percent(1_000_000_000, 1_000_000_000, 4),
            25.0
        );
        // all 4 cores fully busy => 100%
        assert_eq!(
            calc_system_cpu_percent(4_000_000_000, 1_000_000_000, 4),
            100.0
        );
        // idle system => 0%
        assert_eq!(calc_system_cpu_percent(0, 1_000_000_000, 4), 0.0);
        // clamped at 100% even if timing jitter pushes the raw ratio slightly over
        assert_eq!(
            calc_system_cpu_percent(5_000_000_000, 1_000_000_000, 4),
            100.0
        );
        // a zero interval or zero cpu count must not divide-by-zero or panic
        assert_eq!(calc_system_cpu_percent(1_000_000_000, 0, 4), 0.0);
        assert_eq!(
            calc_system_cpu_percent(1_000_000_000, 1_000_000_000, 0),
            0.0
        );
    }

    // test which conditions activate the default execve monitor: explicit request, or
    // fallback when no other monitoring flag was given at all
    #[test]
    fn test_should_run_default_execve_monitor() {
        // local helper so the test can still express cases as a RawArgs, even though the
        // function itself takes individual fields (see its doc comment for why)
        fn check(args: &RawArgs) -> bool {
            should_run_default_execve_monitor(
                args.syscall_execve,
                args.bash,
                args.zsh,
                args.memory_faults.is_some(),
                args.socket,
                args.memory,
                args.cpu,
                args.gpu,
                args.io,
                args.bound,
                args.syscalls.is_some(),
            )
        }

        // explicitly requested: always runs, regardless of what else is set
        let args = RawArgs {
            syscall_execve: true,
            cpu: true,
            ..Default::default()
        };
        assert!(check(&args));

        // nothing else selected: runs as the fallback default
        assert!(check(&RawArgs::default()));

        // any other monitoring flag selected: the default execve monitor does not run
        let args = RawArgs {
            cpu: true,
            ..Default::default()
        };
        assert!(!check(&args));

        let args = RawArgs {
            bash: true,
            ..Default::default()
        };
        assert!(!check(&args));

        let args = RawArgs {
            zsh: true,
            ..Default::default()
        };
        assert!(!check(&args));

        let args = RawArgs {
            memory_faults: Some(1),
            ..Default::default()
        };
        assert!(!check(&args));

        let args = RawArgs {
            socket: true,
            ..Default::default()
        };
        assert!(!check(&args));

        let args = RawArgs {
            memory: true,
            ..Default::default()
        };
        assert!(!check(&args));

        let args = RawArgs {
            gpu: true,
            ..Default::default()
        };
        assert!(!check(&args));

        let args = RawArgs {
            io: true,
            ..Default::default()
        };
        assert!(!check(&args));

        let args = RawArgs {
            syscalls: Some(vec!["execve".to_string()]),
            ..Default::default()
        };
        assert!(!check(&args));
    }

    // test that RawArgs parses with sensible defaults when no flags are given
    #[test]
    fn test_raw_args_parse_defaults() {
        let args = RawArgs::try_parse_from(["panhandle"]).unwrap();
        assert!(!args.bash);
        assert!(!args.cpu);
        assert_eq!(args.poll, None);
        assert_eq!(args.executables, None);
    }

    // test that boolean flags and a value-taking option parse correctly together
    #[test]
    fn test_raw_args_parse_flags_and_value() {
        let args =
            RawArgs::try_parse_from(["panhandle", "--cpu", "--gpu", "--verbose", "--poll", "10"])
                .unwrap();
        assert!(args.cpu);
        assert!(args.gpu);
        assert!(args.verbose);
        assert_eq!(args.poll, Some(10));
    }

    // test that the --bash flag parses correctly and enables bash monitoring
    #[test]
    fn test_raw_args_parse_bash_flag() {
        let args = RawArgs::try_parse_from(["panhandle", "--bash"]).unwrap();
        assert!(args.bash);
        // verify other flags default to false
        assert!(!args.zsh);
        assert!(!args.cpu);
        assert!(!args.syscall_execve);
    }

    // test that the short -b flag for bash also works
    #[test]
    fn test_raw_args_parse_bash_short_flag() {
        let args = RawArgs::try_parse_from(["panhandle", "-b"]).unwrap();
        assert!(args.bash);
    }

    // test every remaining boolean flag's long form individually, so a typo'd or
    // removed #[arg(long)] on any one of them would be caught rather than only being
    // implicitly exercised (or not) as a side effect of some other test
    #[test]
    fn test_raw_args_parse_remaining_bool_flags() {
        type FlagCase = (&'static str, fn(&RawArgs) -> bool);
        let cases: [FlagCase; 9] = [
            ("--zsh", |a: &RawArgs| a.zsh),
            ("--debug", |a: &RawArgs| a.debug),
            ("--json", |a: &RawArgs| a.json),
            ("--quiet", |a: &RawArgs| a.quiet),
            ("--syscall-execve", |a: &RawArgs| a.syscall_execve),
            ("--shells", |a: &RawArgs| a.shells),
            ("--socket", |a: &RawArgs| a.socket),
            ("--memory", |a: &RawArgs| a.memory),
            ("--io", |a: &RawArgs| a.io),
        ];
        for (flag, get) in cases {
            let args = RawArgs::try_parse_from(["panhandle", flag])
                .unwrap_or_else(|e| panic!("{flag} failed to parse: {e}"));
            assert!(get(&args), "{flag} should set its field to true");
        }
    }

    // test the short forms of the remaining flags that have one (mirroring the -b/--bash
    // short-flag test above)
    #[test]
    fn test_raw_args_parse_remaining_short_flags() {
        let args = RawArgs::try_parse_from(["panhandle", "-z"]).unwrap();
        assert!(args.zsh);
        let args = RawArgs::try_parse_from(["panhandle", "-d"]).unwrap();
        assert!(args.debug);
        let args = RawArgs::try_parse_from(["panhandle", "-j"]).unwrap();
        assert!(args.json);
        let args = RawArgs::try_parse_from(["panhandle", "-q"]).unwrap();
        assert!(args.quiet);
        let args = RawArgs::try_parse_from(["panhandle", "-s"]).unwrap();
        assert!(args.syscall_execve);
        let args = RawArgs::try_parse_from(["panhandle", "-v"]).unwrap();
        assert!(args.verbose);
    }

    // test that the output subcommand's --file option parses to the given path
    #[test]
    fn test_raw_args_parse_output_file() {
        let args =
            RawArgs::try_parse_from(["panhandle", "output", "--file", "/var/log/panhandle.log"])
                .unwrap();
        match args.output {
            Some(OutputCommand::Output { file, http, syslog }) => {
                assert_eq!(
                    file,
                    Some(std::path::PathBuf::from("/var/log/panhandle.log"))
                );
                assert_eq!(http, None);
                assert_eq!(syslog, None);
            }
            None => panic!("expected an output subcommand to be parsed"),
        }
    }

    // test that a list option directly before the `output` subcommand doesn't swallow
    // it: list options take one comma-separated value per occurrence, so `output` is
    // never parsed as another list value (previously every one of these failed with
    // "unexpected argument '--file'")
    #[test]
    fn test_raw_args_list_option_before_output_subcommand() {
        for (flag, value) in [
            ("--pid-list", "1,2"),
            ("--executables", "/usr/bin/ls"),
            ("--include-uid", "1000"),
            ("--syscalls", "execve"),
            ("--block-paths", "/etc/shadow"),
            ("--comm-deny", "foo"),
            ("--comm-allow", "foo"),
        ] {
            let args = RawArgs::try_parse_from([
                "panhandle",
                flag,
                value,
                "output",
                "--file",
                "/tmp/panhandle.log",
            ])
            .unwrap_or_else(|e| panic!("{flag} before output failed to parse: {e}"));
            match args.output {
                Some(OutputCommand::Output { file, .. }) => {
                    assert_eq!(file, Some(PathBuf::from("/tmp/panhandle.log")), "{flag}")
                }
                None => panic!("{flag}: output subcommand was swallowed"),
            }
        }

        // repeating a list option accumulates its values
        let args =
            RawArgs::try_parse_from(["panhandle", "--pid-list", "1,2", "--pid-list", "3"]).unwrap();
        assert_eq!(args.pid_list, Some(vec![1, 2, 3]));
    }

    // test that a comma-separated list option parses into the expected Vec
    #[test]
    fn test_raw_args_parse_comma_separated_list() {
        let args =
            RawArgs::try_parse_from(["panhandle", "--executables", "/bin/ls,/bin/cat,/bin/echo"])
                .unwrap();
        assert_eq!(
            args.executables,
            Some(vec![
                "/bin/ls".to_string(),
                "/bin/cat".to_string(),
                "/bin/echo".to_string()
            ])
        );
    }

    // test that the `output` subcommand and its --http/--syslog options parse correctly,
    // including a bare --syslog with no value
    #[test]
    fn test_raw_args_parse_output_subcommand() {
        let args = RawArgs::try_parse_from([
            "panhandle",
            "output",
            "--http",
            "http://localhost:8080",
            "--syslog",
        ])
        .unwrap();
        match args.output {
            Some(OutputCommand::Output { http, syslog, .. }) => {
                assert_eq!(http, Some("http://localhost:8080".to_string()));
                // bare --syslog with no value parses as Some(None)
                assert_eq!(syslog, Some(None));
            }
            None => panic!("expected an output subcommand to be parsed"),
        }
    }

    // test that --poll's value_parser range (1..) rejects 0 at parse time
    #[test]
    fn test_raw_args_parse_poll_rejects_zero() {
        assert!(RawArgs::try_parse_from(["panhandle", "--poll", "0"]).is_err());
    }

    // test that the typed value parsers reject malformed scalars at parse time rather
    // than deferring the failure to runtime
    #[test]
    fn test_raw_args_parse_invalid_scalars() {
        // a negative PID fails the u32 parse for --pid-list
        assert!(RawArgs::try_parse_from(["panhandle", "--pid-list", "-1"]).is_err());
        // a non-numeric UID fails the u32 parse for --exclude-min-uid
        assert!(RawArgs::try_parse_from(["panhandle", "--exclude-min-uid", "notanumber"]).is_err());
        // a negative memory-faults threshold fails the u64 parse
        assert!(RawArgs::try_parse_from(["panhandle", "--memory-faults", "-5"]).is_err());
    }

    // test that resolve_comm_list_mode picks the right mode for each list combination, and
    // errors when both --comm-deny and --comm-allow are provided rather than silently
    // preferring one
    #[test]
    fn test_resolve_comm_list_mode() {
        assert_eq!(
            resolve_comm_list_mode(&None, &None),
            Ok((NO_LIST, Vec::new()))
        );

        let deny = Some(vec!["bash".to_string()]);
        assert_eq!(
            resolve_comm_list_mode(&deny, &None),
            Ok((DENY_LIST, vec!["bash".to_string()]))
        );

        let allow = Some(vec!["sh".to_string()]);
        assert_eq!(
            resolve_comm_list_mode(&None, &allow),
            Ok((ALLOW_LIST, vec!["sh".to_string()]))
        );

        // an empty list (e.g. `comm_allow: []` in a config file) counts as not
        // provided - an empty allow list would otherwise block every process
        let empty_deny = Some(Vec::new());
        assert_eq!(
            resolve_comm_list_mode(&empty_deny, &None),
            Ok((NO_LIST, Vec::new()))
        );
        let empty_allow = Some(Vec::new());
        assert_eq!(
            resolve_comm_list_mode(&None, &empty_allow),
            Ok((NO_LIST, Vec::new()))
        );
        assert_eq!(
            resolve_comm_list_mode(&deny, &empty_allow),
            Ok((DENY_LIST, vec!["bash".to_string()]))
        );

        // both provided: must error rather than silently picking one
        assert!(resolve_comm_list_mode(&deny, &allow).is_err());
    }

    // test that an empty --executables list matches everything (the "monitor everything"
    // default), and that a populated one matches only its exact entries
    #[test]
    fn test_event_matches_executable_filter() {
        // no filter configured: every event is reported
        assert!(event_matches_executable_filter(&[], "/usr/bin/ssh"));
        assert!(event_matches_executable_filter(&[], ""));

        let filter = vec!["/usr/bin/ssh".to_string(), "/usr/bin/scp".to_string()];
        assert!(event_matches_executable_filter(&filter, "/usr/bin/ssh"));
        assert!(event_matches_executable_filter(&filter, "/usr/bin/scp"));
        assert!(!event_matches_executable_filter(&filter, "/usr/bin/ls"));
        // matching is exact, not prefix/substring based
        assert!(!event_matches_executable_filter(&filter, "/usr/bin"));
        assert!(!event_matches_executable_filter(&filter, "ssh"));
        assert!(!event_matches_executable_filter(&filter, ""));
    }

    // regression test: a batch drained from the ring buffer holds many unrelated events,
    // so a non-matching event must skip only itself. Previously the filter used `break`,
    // which abandoned every event queued behind the first non-match -- silently dropping
    // matching events whenever --executables was set. Mirrors the per-event filtering
    // loop in consume_shell_ebpf_map/consume_execve_ebpf_map, which can't be driven
    // directly from a test without a live eBPF ring buffer.
    #[test]
    fn test_executable_filter_skips_only_nonmatching_events() {
        let filter = vec!["/usr/bin/ssh".to_string()];
        // the non-matching event is deliberately first, ahead of two matching ones
        let batch = ["/usr/bin/ls", "/usr/bin/ssh", "/usr/bin/ssh"];

        let mut reported = Vec::new();
        for event in batch {
            if !event_matches_executable_filter(&filter, event) {
                continue;
            }
            reported.push(event);
        }

        assert_eq!(reported, vec!["/usr/bin/ssh", "/usr/bin/ssh"]);
    }

    // test the executable-count and uid-count limit checks at and past their boundary
    #[test]
    fn test_validate_count_executables() {
        assert!(validate_count(EXECUTABLE_COUNT, EXECUTABLE_COUNT, "executables").is_ok());
        assert!(validate_count(EXECUTABLE_COUNT + 1, EXECUTABLE_COUNT, "executables").is_err());
    }

    #[test]
    fn test_validate_count_uids() {
        assert!(validate_count(UID_COUNT, UID_COUNT, "UIDs").is_ok());
        assert!(validate_count(UID_COUNT + 1, UID_COUNT, "UIDs").is_err());
    }

    // test the same boundary against the process-blocking count limits, which main()
    // enforces at runtime (via validate_count) since clap can't reject an over-limit
    // comma-separated --block-paths/--comm-allow/--comm-deny list at parse time
    #[test]
    fn test_validate_count_block_paths() {
        assert!(
            validate_count(MAX_BLOCKED_PATHS, MAX_BLOCKED_PATHS, "block-paths entries").is_ok()
        );
        assert!(
            validate_count(
                MAX_BLOCKED_PATHS + 1,
                MAX_BLOCKED_PATHS,
                "block-paths entries"
            )
            .is_err()
        );
    }

    #[test]
    fn test_validate_count_comm_lists() {
        assert!(
            validate_count(
                MAX_BLOCKED_COMMS,
                MAX_BLOCKED_COMMS,
                "comm-allow/comm-deny entries"
            )
            .is_ok()
        );
        assert!(
            validate_count(
                MAX_BLOCKED_COMMS + 1,
                MAX_BLOCKED_COMMS,
                "comm-allow/comm-deny entries"
            )
            .is_err()
        );
    }

    // test that the validate_count error message interpolates the label and the limit so
    // callers can tell which limit was exceeded
    #[test]
    fn test_validate_count_error_message() {
        let err =
            validate_count(EXECUTABLE_COUNT + 1, EXECUTABLE_COUNT, "executables").unwrap_err();
        assert_eq!(
            err,
            format!(
                "The number of executables requested to monitor exceeds the maximum of {}",
                EXECUTABLE_COUNT
            )
        );

        let err = validate_count(UID_COUNT + 1, UID_COUNT, "UIDs").unwrap_err();
        assert_eq!(
            err,
            format!(
                "The number of UIDs requested to monitor exceeds the maximum of {}",
                UID_COUNT
            )
        );
    }

    // test that get_canonical_executable_list keeps the original path, adds a distinct
    // canonical form when the input resolves through a symlink, and doesn't choke on a
    // nonexistent path
    #[test]
    fn test_get_canonical_executable_list() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "panhandle_test_geel_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();

        let real_file = base.join("mybin");
        std::fs::write(&real_file, b"").unwrap();

        let symlink_path = base.join("mybin_link");
        symlink(&real_file, &symlink_path).unwrap();

        let nonexistent = base.join("does_not_exist");

        let input = vec![
            symlink_path.to_string_lossy().to_string(),
            nonexistent.to_string_lossy().to_string(),
        ];

        let result = get_canonical_executable_list(&input);

        // the originally-provided path is always kept, even after canonicalization
        assert!(result.contains(&symlink_path.to_string_lossy().to_string()));
        // a symlink resolves to an additional canonical entry pointing at the real file
        let canonical_real = std::fs::canonicalize(&real_file).unwrap();
        assert!(result.contains(&canonical_real.to_string_lossy().to_string()));
        // a nonexistent path yields no canonical form beyond itself
        assert!(result.contains(&nonexistent.to_string_lossy().to_string()));
        assert_eq!(result.len(), 3);

        // an empty input list yields an empty output list without panicking
        let empty_input: Vec<String> = Vec::new();
        assert!(get_canonical_executable_list(&empty_input).is_empty());

        std::fs::remove_dir_all(&base).ok();
    }

    // test that --syscalls, --memory-faults, --exclude-min-uid/--exclude-max-uid,
    // --pid-list, and --include-uid all parse into their expected typed values
    #[test]
    fn test_raw_args_parse_remaining_scalar_and_list_options() {
        let args = RawArgs::try_parse_from([
            "panhandle",
            "--syscalls",
            "openat,connect",
            "--memory-faults",
            "100",
            "--exclude-min-uid",
            "1",
            "--exclude-max-uid",
            "998",
            "--pid-list",
            "123,456",
            "--include-uid",
            "1000,1001",
        ])
        .unwrap();

        assert_eq!(
            args.syscalls,
            Some(vec!["openat".to_string(), "connect".to_string()])
        );
        assert_eq!(args.memory_faults, Some(100));
        assert_eq!(args.exclude_min_uid, Some(1));
        assert_eq!(args.exclude_max_uid, Some(998));
        assert_eq!(args.pid_list, Some(vec![123, 456]));
        assert_eq!(
            args.include_uid,
            Some(vec!["1000".to_string(), "1001".to_string()])
        );
    }

    // test that the process-blocking list options (--block-paths, --comm-allow,
    // --comm-deny) parse correctly
    #[test]
    fn test_raw_args_parse_block_paths_and_comm_lists() {
        let args = RawArgs::try_parse_from([
            "panhandle",
            "--block-paths",
            "/usr/bin/nc,/bin/sh",
            "--comm-allow",
            "bash,zsh",
            "--comm-deny",
            "nc,ncat",
        ])
        .unwrap();

        assert_eq!(
            args.block_paths,
            Some(vec!["/usr/bin/nc".to_string(), "/bin/sh".to_string()])
        );
        assert_eq!(
            args.comm_allow,
            Some(vec!["bash".to_string(), "zsh".to_string()])
        );
        assert_eq!(
            args.comm_deny,
            Some(vec!["nc".to_string(), "ncat".to_string()])
        );
    }

    // test that --block-paths entries are accepted right up to MAX_PATH_LENGTH bytes and
    // rejected one byte past it, rather than silently truncating
    #[test]
    fn test_raw_args_parse_block_paths_length_boundary() {
        let at_limit = "a".repeat(MAX_PATH_LENGTH);
        assert!(RawArgs::try_parse_from(["panhandle", "--block-paths", &at_limit]).is_ok());

        let over_limit = "a".repeat(MAX_PATH_LENGTH + 1);
        assert!(RawArgs::try_parse_from(["panhandle", "--block-paths", &over_limit]).is_err());
    }

    // test that --comm-allow/--comm-deny entries are accepted right up to MAX_COMM_LENGTH
    // bytes and rejected one byte past it
    #[test]
    fn test_raw_args_parse_comm_length_boundary() {
        let at_limit = "a".repeat(MAX_COMM_LENGTH);
        assert!(RawArgs::try_parse_from(["panhandle", "--comm-allow", &at_limit]).is_ok());
        assert!(RawArgs::try_parse_from(["panhandle", "--comm-deny", &at_limit]).is_ok());

        let over_limit = "a".repeat(MAX_COMM_LENGTH + 1);
        assert!(RawArgs::try_parse_from(["panhandle", "--comm-allow", &over_limit]).is_err());
        assert!(RawArgs::try_parse_from(["panhandle", "--comm-deny", &over_limit]).is_err());
    }

    // test that --block-paths accepts exactly MAX_BLOCKED_PATHS entries and rejects one
    // more, enforced by clap's num_args upper bound
    #[test]
    fn test_raw_args_parse_block_paths_count_boundary() {
        let at_limit: Vec<String> = (0..MAX_BLOCKED_PATHS)
            .map(|i| format!("/bin/p{i}"))
            .collect();
        assert!(
            RawArgs::try_parse_from(["panhandle", "--block-paths", &at_limit.join(",")]).is_ok()
        );

        // NOTE: clap's num_args upper bound is enforced per raw CLI token, not per
        // value_delimiter-split entry, so it can't reject an over-limit comma-separated
        // list at parse time. The actual limit is enforced downstream in main() via
        // validate_count against MAX_BLOCKED_PATHS -- see test_validate_count_block_paths.
        let over_limit: Vec<String> = (0..MAX_BLOCKED_PATHS + 1)
            .map(|i| format!("/bin/p{i}"))
            .collect();
        let parsed =
            RawArgs::try_parse_from(["panhandle", "--block-paths", &over_limit.join(",")]).unwrap();
        assert_eq!(parsed.block_paths.unwrap().len(), MAX_BLOCKED_PATHS + 1);
    }

    // test that --comm-allow parses at and past MAX_BLOCKED_COMMS entries; like
    // --block-paths, clap's num_args upper bound doesn't reject an over-limit
    // comma-separated list at parse time (see test_raw_args_parse_block_paths_count_boundary),
    // so the actual limit is enforced downstream via validate_count -- see
    // test_validate_count_comm_lists
    #[test]
    fn test_raw_args_parse_comm_allow_count_boundary() {
        let at_limit: Vec<String> = (0..MAX_BLOCKED_COMMS).map(|i| format!("c{i}")).collect();
        let parsed =
            RawArgs::try_parse_from(["panhandle", "--comm-allow", &at_limit.join(",")]).unwrap();
        assert_eq!(parsed.comm_allow.unwrap().len(), MAX_BLOCKED_COMMS);

        let over_limit: Vec<String> = (0..MAX_BLOCKED_COMMS + 1)
            .map(|i| format!("c{i}"))
            .collect();
        let parsed =
            RawArgs::try_parse_from(["panhandle", "--comm-allow", &over_limit.join(",")]).unwrap();
        assert_eq!(parsed.comm_allow.unwrap().len(), MAX_BLOCKED_COMMS + 1);
    }

    // regression test covering every non-bool CLI override field in merge_args at once,
    // so a field that's added later but forgotten in the override list (a copy-paste-prone
    // block of ~10 near-identical `if cli_args.X.is_some() { ... }` statements) is caught
    // here instead of only showing up as a confusing end-to-end config-file bug
    #[tokio::test]
    async fn test_merge_args_overrides_all_scalar_and_list_fields() {
        let config = ConfigArgs {
            exclude_min_uid: Some(1),
            exclude_max_uid: Some(500),
            executables: Some(vec!["/bin/old".to_string()]),
            include_uid: Some(vec!["1".to_string()]),
            memory_faults: Some(1),
            poll: Some(5),
            pid_list: Some(vec![1]),
            syscalls: Some(vec!["old_syscall".to_string()]),
            block_paths: Some(vec!["/old/path".to_string()]),
            comm_allow: Some(vec!["old_allow".to_string()]),
            comm_deny: Some(vec!["old_deny".to_string()]),
            ..Default::default()
        };

        let cli = RawArgs {
            exclude_min_uid: Some(2),
            exclude_max_uid: Some(600),
            executables: Some(vec!["/bin/new".to_string()]),
            include_uid: Some(vec!["2".to_string()]),
            memory_faults: Some(2),
            poll: Some(10),
            pid_list: Some(vec![2]),
            syscalls: Some(vec!["new_syscall".to_string()]),
            block_paths: Some(vec!["/new/path".to_string()]),
            comm_allow: Some(vec!["new_allow".to_string()]),
            comm_deny: Some(vec!["new_deny".to_string()]),
            ..Default::default()
        };

        let merged = merge_args(cli, config).await;

        assert_eq!(merged.exclude_min_uid, Some(2));
        assert_eq!(merged.exclude_max_uid, Some(600));
        assert_eq!(merged.executables, Some(vec!["/bin/new".to_string()]));
        assert_eq!(merged.include_uid, Some(vec!["2".to_string()]));
        assert_eq!(merged.memory_faults, Some(2));
        assert_eq!(merged.poll, Some(10));
        assert_eq!(merged.pid_list, Some(vec![2]));
        assert_eq!(merged.syscalls, Some(vec!["new_syscall".to_string()]));
        assert_eq!(merged.block_paths, Some(vec!["/new/path".to_string()]));
        assert_eq!(merged.comm_allow, Some(vec!["new_allow".to_string()]));
        assert_eq!(merged.comm_deny, Some(vec!["new_deny".to_string()]));
    }

    // test that fields left unset on the CLI pass the config file's value through
    // unchanged, rather than being wiped out by an unconditional overwrite
    #[tokio::test]
    async fn test_merge_args_preserves_config_when_cli_field_unset() {
        let config = ConfigArgs {
            pid_list: Some(vec![42]),
            syscalls: Some(vec!["execve".to_string()]),
            block_paths: Some(vec!["/etc/shadow".to_string()]),
            comm_allow: Some(vec!["sshd".to_string()]),
            ..Default::default()
        };
        let cli = RawArgs {
            ..Default::default()
        };

        let merged = merge_args(cli, config).await;

        assert_eq!(merged.pid_list, Some(vec![42]));
        assert_eq!(merged.syscalls, Some(vec!["execve".to_string()]));
        assert_eq!(merged.block_paths, Some(vec!["/etc/shadow".to_string()]));
        assert_eq!(merged.comm_allow, Some(vec!["sshd".to_string()]));
    }

    // test that merge_args creates the output list from scratch when the config file
    // declares no outputs at all but the CLI provides one or more
    #[tokio::test]
    async fn test_merge_args_creates_outputs_when_config_has_none() {
        // config with no output section
        let config = ConfigArgs {
            ..Default::default()
        };
        // CLI specifies file, http, and syslog together
        let cli = RawArgs {
            output: Some(OutputCommand::Output {
                file: Some(PathBuf::from("/tmp/panhandle.log")),
                http: Some("http://localhost:4319/raw-audit".to_string()),
                syslog: Some(Some("localhost:514/tcp".to_string())),
            }),
            ..Default::default()
        };

        let merged = merge_args(cli, config).await;

        // all three outputs survive the merge into a single OutputCommand
        assert_eq!(
            merged.output,
            Some(OutputCommand::Output {
                file: Some(PathBuf::from("/tmp/panhandle.log")),
                http: Some("http://localhost:4319/raw-audit".to_string()),
                syslog: Some(Some("localhost:514/tcp".to_string())),
            })
        );
    }

    // test that a CLI output subcommand with only some fields set still merges into an
    // existing config output list without disturbing the other entries
    #[tokio::test]
    async fn test_merge_args_output_partial_update_nonempty() {
        // config declares file + syslog outputs
        let config = ConfigArgs {
            output: Some(vec![
                OutputConfig::File {
                    file: PathBuf::from("/var/log/panhandle/panhandle.log"),
                },
                OutputConfig::Syslog {
                    syslog: Some(Some("hpcsyslog.lanl.gov:514/tcp".to_string())),
                },
            ]),
            ..Default::default()
        };
        // CLI only overrides the syslog destination (matching test_merge_args_valid's
        // documented intent of keeping the file option untouched)
        let cli = RawArgs {
            output: Some(OutputCommand::Output {
                file: None,
                http: None,
                syslog: Some(Some("unix".to_string())),
            }),
            ..Default::default()
        };

        let merged = merge_args(cli, config).await;

        // the config's file output survives untouched, only the syslog destination is
        // overridden, all collapsed into a single OutputCommand
        assert_eq!(
            merged.output,
            Some(OutputCommand::Output {
                file: Some(PathBuf::from("/var/log/panhandle/panhandle.log")),
                http: None,
                syslog: Some(Some("unix".to_string())),
            })
        );
    }

    // regression test: a CLI output type the config file never declared must still take
    // effect. The merge previously only rewrote entries already present in the config's
    // output list, so an --http endpoint given on the command line against a config
    // declaring only file/syslog (as the shipped /opt/panhandle/panhandle.yaml does) was
    // silently discarded, contrary to the documented CLI-overrides-config precedence.
    #[tokio::test]
    async fn test_merge_args_adds_cli_output_type_absent_from_config() {
        // config declares file + syslog, but no http endpoint
        let config = ConfigArgs {
            output: Some(vec![
                OutputConfig::File {
                    file: PathBuf::from("/var/log/panhandle/panhandle.log"),
                },
                OutputConfig::Syslog {
                    syslog: Some(Some("hpcsyslog.lanl.gov:514/tcp".to_string())),
                },
            ]),
            ..Default::default()
        };
        // CLI adds an http endpoint the config never mentioned
        let cli = RawArgs {
            output: Some(OutputCommand::Output {
                file: None,
                http: Some("http://localhost:4319/raw-audit".to_string()),
                syslog: None,
            }),
            ..Default::default()
        };

        let merged = merge_args(cli, config).await;

        // the config's file/syslog outputs survive untouched and the CLI's http endpoint
        // is added rather than dropped
        assert_eq!(
            merged.output,
            Some(OutputCommand::Output {
                file: Some(PathBuf::from("/var/log/panhandle/panhandle.log")),
                http: Some("http://localhost:4319/raw-audit".to_string()),
                syslog: Some(Some("hpcsyslog.lanl.gov:514/tcp".to_string())),
            })
        );
    }

    // test that merge_provenance reports "cli" for a field only the CLI set, "config"
    // for a field only the config file set, "cli" for a field both set (CLI always
    // wins per merge_args), and omits a field neither side set entirely
    #[test]
    fn test_merge_provenance_reports_effective_source_per_field() {
        let cli = RawArgs {
            poll: Some(1),                           // cli-only
            pid_list: Some(vec![1]),                 // both sides set -> cli should win
            comm_allow: Some(vec!["x".to_string()]), // cli-only
            ..Default::default()
        };
        let config = ConfigArgs {
            pid_list: Some(vec![2]), // both sides set -> cli should win
            syscalls: Some(vec!["execve".to_string()]), // config-only
            // exclude_min_uid, exclude_max_uid, executables, include_uid,
            // memory_faults, block_paths, comm_deny: neither side sets these
            ..Default::default()
        };

        let provenance = merge_provenance(&cli, &config);

        assert!(provenance.contains(&"poll=cli".to_string()));
        assert!(provenance.contains(&"pid_list=cli".to_string()));
        assert!(provenance.contains(&"comm_allow=cli".to_string()));
        assert!(provenance.contains(&"syscalls=config".to_string()));
        // exactly these 4 fields were set by either side; every other field is absent
        assert_eq!(provenance.len(), 4);
    }

    // test that merge_provenance returns nothing when neither side set any of the
    // Option-typed fields it tracks (e.g. a config file that only sets bool flags)
    #[test]
    fn test_merge_provenance_empty_when_nothing_set() {
        let cli = RawArgs {
            ..Default::default()
        };
        let config = ConfigArgs {
            cpu: true, // a bool field - merge_provenance doesn't track these at all
            ..Default::default()
        };

        assert!(merge_provenance(&cli, &config).is_empty());
    }

    // test that apply_socket_stats_event folds deltas from the socket_events ring
    // buffer into the shared per-pid accumulator correctly: repeated events for the
    // same pid accumulate, a decrement below zero saturates at 0 instead of
    // underflowing/panicking, UDP sockets are counted up and down like the TCP states,
    // and different pids get independent entries
    #[test]
    fn test_apply_socket_stats_event_accumulates() {
        use std::{
            collections::HashMap,
            sync::{Arc, Mutex},
        };

        let net_stats: SharedNetStats = Arc::new(Mutex::new(HashMap::new()));

        // first event for pid 100: a new TCP connection plus some bytes sent
        let mut e1 = SocketStatsEvent::new(100);
        e1.tcp_established_delta = 1;
        e1.bytes_sent_delta = 1000;
        e1.packets_sent_delta = 1;
        apply_socket_stats_event(&net_stats, &e1);

        // second event, same pid: another established connection, more bytes, and a
        // UDP socket opened
        let mut e2 = SocketStatsEvent::new(100);
        e2.tcp_established_delta = 1;
        e2.bytes_sent_delta = 500;
        e2.bytes_recv_delta = 2000;
        e2.packets_recv_delta = 3;
        e2.udp_sockets_delta = 1;
        apply_socket_stats_event(&net_stats, &e2);

        {
            let map = net_stats.lock().unwrap();
            let stats = &map[&100];
            assert_eq!(
                stats.tcp_established, 2,
                "established count should accumulate"
            );
            assert_eq!(stats.bytes_sent, 1500);
            assert_eq!(stats.bytes_recv, 2000);
            assert_eq!(stats.packets_sent, 1);
            assert_eq!(stats.packets_recv, 3);
            assert_eq!(stats.udp_sockets, 1);
        }

        // a decrement (connection closing) brings established back down...
        let mut e3 = SocketStatsEvent::new(100);
        e3.tcp_established_delta = -1;
        apply_socket_stats_event(&net_stats, &e3);
        assert_eq!(net_stats.lock().unwrap()[&100].tcp_established, 1);

        // ...and a decrement past zero saturates at 0 rather than underflowing/panicking
        let mut e4 = SocketStatsEvent::new(100);
        e4.tcp_established_delta = -5;
        apply_socket_stats_event(&net_stats, &e4);
        assert_eq!(net_stats.lock().unwrap()[&100].tcp_established, 0);

        // an event without a UDP delta leaves the count alone; closing the socket
        // takes it back down
        let e5 = SocketStatsEvent::new(100);
        apply_socket_stats_event(&net_stats, &e5);
        assert_eq!(net_stats.lock().unwrap()[&100].udp_sockets, 1);
        let mut e5 = SocketStatsEvent::new(100);
        e5.udp_sockets_delta = -1;
        apply_socket_stats_event(&net_stats, &e5);
        assert_eq!(net_stats.lock().unwrap()[&100].udp_sockets, 0);

        // a different pid gets its own independent entry, untouched by pid 100's events
        let mut e6 = SocketStatsEvent::new(200);
        e6.bytes_sent_delta = 42;
        apply_socket_stats_event(&net_stats, &e6);
        let map = net_stats.lock().unwrap();
        assert_eq!(map[&200].bytes_sent, 42);
        assert_eq!(map[&200].tcp_established, 0);
        assert_eq!(map.len(), 2, "pid 100 and pid 200 should both be present");
    }

    // test that prune_dead_pids removes exactly the given pids from the shared
    // accumulator, leaves everything else untouched, and is a no-op (in particular,
    // doesn't panic trying to lock/iterate) on an empty dead_pids list -- without this,
    // a pid that ever sent/received data would stay in the map forever, growing it
    // unboundedly on a long-running host
    #[test]
    fn test_prune_dead_pids() {
        use std::{
            collections::HashMap,
            sync::{Arc, Mutex},
        };

        let net_stats: SharedNetStats = Arc::new(Mutex::new(HashMap::from([
            (1, NetStats::new()),
            (2, NetStats::new()),
            (3, NetStats::new()),
        ])));

        // pid 2 is gone; 1 and 3 are still live
        prune_dead_pids(&net_stats, vec![2]);
        {
            let map = net_stats.lock().unwrap();
            assert_eq!(
                map.keys()
                    .copied()
                    .collect::<std::collections::HashSet<_>>(),
                std::collections::HashSet::from([1, 3]),
                "only pid 2 should have been removed"
            );
        }

        // an empty dead_pids list changes nothing
        prune_dead_pids(&net_stats, vec![]);
        assert_eq!(net_stats.lock().unwrap().len(), 2);

        // pruning a pid that isn't present is a harmless no-op, not an error
        prune_dead_pids(&net_stats, vec![999]);
        assert_eq!(net_stats.lock().unwrap().len(), 2);

        // pruning everything empties the map
        prune_dead_pids(&net_stats, vec![1, 3]);
        assert!(net_stats.lock().unwrap().is_empty());
    }

    // test that ip_to_interface matches both IPv4 and IPv6 addresses to their owning
    // interface, and returns None for an address matching no known interface
    #[test]
    fn test_ip_to_interface() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        use network_interface::{Addr, NetworkInterface, V4IfAddr, V6IfAddr};

        let iface = NetworkInterface {
            name: "eth0".to_string(),
            addr: vec![
                Addr::V4(V4IfAddr {
                    ip: Ipv4Addr::new(10, 0, 0, 5),
                    broadcast: None,
                    netmask: None,
                }),
                Addr::V6(V6IfAddr {
                    ip: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                    broadcast: None,
                    netmask: None,
                }),
            ],
            mac_addr: Some("aa:bb:cc:dd:ee:ff".to_string()),
            index: 1,
            internal: false,
        };
        let interfaces = vec![iface];

        // IPv4 address resolves to the matching interface
        assert_eq!(
            ip_to_interface(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), &interfaces),
            Some(("eth0".to_string(), "10.0.0.5".to_string()))
        );

        // IPv6 address resolves to the matching interface too
        assert_eq!(
            ip_to_interface(
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                &interfaces
            ),
            Some(("eth0".to_string(), "fe80::1".to_string()))
        );

        // an address that matches no known interface returns None
        assert_eq!(
            ip_to_interface(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)), &interfaces),
            None
        );
    }

    // test get_network_info's fallback chain: an all-unknown result when there's no
    // matching connection, whether or not a non-loopback interface exists (the first
    // such interface used to be guessed; it no longer is)
    #[test]
    fn test_get_network_info_fallback_and_unknown() {
        use std::net::Ipv4Addr;

        use network_interface::{Addr, NetworkInterface, V4IfAddr};

        // guaranteed not to be a real running process, so get_active_connection_info's
        // /proc/<pid>/net/{tcp,tcp6,udp} reads all fail and it deterministically returns
        // None, exercising get_network_info's fallback path
        let nonexistent_pid = u32::MAX;

        // no interfaces at all -> fully unknown fallback
        assert_eq!(
            get_network_info(nonexistent_pid, &[]),
            (
                "unknown".to_string(),
                "0.0.0.0".to_string(),
                "00:00:00:00:00:00".to_string()
            )
        );

        // only "lo" present -> still falls through to fully unknown, since the fallback
        // loop explicitly skips "lo"
        let lo = NetworkInterface {
            name: "lo".to_string(),
            addr: vec![Addr::V4(V4IfAddr {
                ip: Ipv4Addr::new(127, 0, 0, 1),
                broadcast: None,
                netmask: None,
            })],
            mac_addr: None,
            index: 1,
            internal: true,
        };
        assert_eq!(
            get_network_info(nonexistent_pid, std::slice::from_ref(&lo)),
            (
                "unknown".to_string(),
                "0.0.0.0".to_string(),
                "00:00:00:00:00:00".to_string()
            )
        );

        // with no owned socket, a non-"lo" interface isn't guessed either
        let eth0 = NetworkInterface {
            name: "eth0".to_string(),
            addr: vec![Addr::V4(V4IfAddr {
                ip: Ipv4Addr::new(192, 168, 1, 10),
                broadcast: None,
                netmask: None,
            })],
            mac_addr: Some("11:22:33:44:55:66".to_string()),
            index: 2,
            internal: false,
        };
        assert_eq!(
            get_network_info(nonexistent_pid, &[lo, eth0]),
            (
                "unknown".to_string(),
                "0.0.0.0".to_string(),
                "00:00:00:00:00:00".to_string()
            )
        );
    }

    // test that get_process_name resolves the current process's own comm, and returns
    // None for a PID that can't possibly exist
    #[test]
    fn test_get_process_name() {
        let pid = std::process::id();
        let name = get_process_name(pid);
        assert!(name.is_some_and(|n| !n.is_empty()));

        assert_eq!(get_process_name(u32::MAX), None);
    }

    // test that get_parent_pid returns the same value as independently reading
    // /proc/self/status's PPid field, and errors for a PID that can't possibly exist
    #[test]
    fn test_get_parent_pid() {
        let pid = std::process::id();
        let ppid = get_parent_pid(pid).expect("stat should succeed for the current process");

        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let expected_ppid: u32 = status
            .lines()
            .find_map(|l| l.strip_prefix("PPid:"))
            .expect("PPid field should be present in /proc/self/status")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(ppid, expected_ppid);

        assert!(get_parent_pid(u32::MAX).is_err());
    }

    // test that get_process_uid returns the same value as independently reading
    // /proc/self/status's real UID (the first of the four values on the "Uid:" line), and
    // None for a PID that can't possibly exist
    #[test]
    fn test_get_process_uid() {
        let pid = std::process::id();
        let uid = get_process_uid(pid).expect("status should succeed for the current process");

        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let expected_uid: u32 = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .expect("Uid field should be present in /proc/self/status")
            .split_whitespace()
            .next()
            .expect("Uid field should have at least one value")
            .parse()
            .unwrap();
        assert_eq!(uid, expected_uid);

        assert_eq!(get_process_uid(u32::MAX), None);
    }

    // test that resolve_username resolves the current process's own real UID to a
    // non-empty name, and falls back to "unknown" (rather than panicking) for a UID that
    // can't possibly map to a real user
    #[test]
    fn test_resolve_username() {
        let pid = std::process::id();
        let uid = get_process_uid(pid).expect("status should succeed for the current process");
        assert!(!resolve_username(uid).is_empty());

        assert_eq!(resolve_username(u32::MAX), "unknown");
    }

    // test that json_quoted escapes every JSON-hostile character class (quotes,
    // backslashes, control chars) and that the escaped output round-trips through a real
    // serde_json parse back to the original string unchanged
    #[test]
    fn test_json_quoted_escaping() {
        // plain strings pass through wrapped in quotes
        assert_eq!(json_quoted("plain"), "\"plain\"");
        // embedded quotes are backslash-escaped
        assert_eq!(json_quoted("say \"hi\""), "\"say \\\"hi\\\"\"");
        // backslashes are doubled
        assert_eq!(json_quoted("a\\b"), "\"a\\\\b\"");
        // control characters (here ESC) become \u escapes, not raw bytes
        assert_eq!(json_quoted("esc\u{1b}ape"), "\"esc\\u001bape\"");
        // the escaped output must parse back to the original, byte for byte
        let hostile = "q\"\\\u{1b}\n\t";
        assert_eq!(
            json_quoted(hostile),
            serde_json::to_string(hostile).unwrap()
        );
        let roundtrip: String = serde_json::from_str(&json_quoted(hostile)).unwrap();
        assert_eq!(roundtrip, hostile);
    }

    // test format_owner's rendering for every combination of resolved/unresolved
    // uid/username -- in particular that a resolvable uid of 0 (root) renders as "0", not
    // "unknown", so it stays distinguishable from a genuinely unresolved uid
    #[test]
    fn test_format_owner() {
        assert_eq!(
            format_owner(Some(0), Some("root")),
            ("0".to_string(), "root".to_string())
        );
        assert_eq!(
            format_owner(Some(1000), Some("dmcgee")),
            ("1000".to_string(), "dmcgee".to_string())
        );
        // uid resolved but username lookup failed
        assert_eq!(
            format_owner(Some(100998), Some("unknown")),
            ("100998".to_string(), "unknown".to_string())
        );
        // uid itself couldn't be resolved at all
        assert_eq!(
            format_owner(None, Some("unknown")),
            ("unknown".to_string(), "unknown".to_string())
        );
        assert_eq!(
            format_owner(None, None),
            ("unknown".to_string(), "unknown".to_string())
        );
    }

    // test format_state's rendering of a present vs. absent process state
    #[test]
    fn test_format_state() {
        assert_eq!(format_state(Some('R')), "R");
        assert_eq!(format_state(Some('S')), "S");
        assert_eq!(format_state(None), "");
    }

    // test format_state_prose's human-readable rendering of every /proc state char,
    // including the fallback for an unrecognized or absent state
    #[test]
    fn test_format_state_prose() {
        assert_eq!(format_state_prose(Some('R')), "running");
        assert_eq!(format_state_prose(Some('S')), "sleeping");
        assert_eq!(format_state_prose(Some('D')), "disk sleep");
        assert_eq!(format_state_prose(Some('Z')), "zombie");
        assert_eq!(format_state_prose(Some('T')), "stopped");
        assert_eq!(format_state_prose(Some('t')), "tracing stop");
        assert_eq!(format_state_prose(Some('X')), "dead");
        assert_eq!(format_state_prose(Some('I')), "idle");
        assert_eq!(format_state_prose(Some('P')), "parked");
        assert_eq!(format_state_prose(Some('?')), "unknown");
        assert_eq!(format_state_prose(None), "unknown");
    }

    // test the CPU plain-text builder: verbose mode carries parent/owner/state and timing
    // fields, compact mode keeps just PID/comm plus the CPU percentages
    #[test]
    fn test_format_cpu_prose() {
        let verbose = format_cpu_prose(
            true,
            42,
            "bash",
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            1234.5,
            56.25,
            12.5,
            7.25,
            90.0,
        );
        assert_eq!(
            verbose,
            "Type: cpu, PID: 42, Comm: bash, Parent PID: 1, Parent Comm: systemd, User ID: 0, User: root, State: sleeping, Total Time: 1234.50 ms, Delta Time: 56.25 ms, CPU: 12.50%, Avg CPU: 7.25%, Max CPU: 90.00%"
        );

        let compact = format_cpu_prose(
            false, 42, "bash", None, None, None, None, None, 0.0, 0.0, 12.5, 7.25, 90.0,
        );
        assert_eq!(
            compact,
            "Type: cpu, PID: 42, Comm: bash, CPU: 12.50%, Avg CPU: 7.25%, Max CPU: 90.00%"
        );
    }

    // test the CPU not-found builder, which reports a process that vanished between the
    // scan and report phases
    #[test]
    fn test_format_cpu_not_found_prose() {
        let verbose = format_cpu_not_found_prose(
            true,
            42,
            "bash",
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
        );
        assert_eq!(
            verbose,
            "Type: cpu, PID: 42, Comm: bash, Parent PID: 1, Parent Comm: systemd, User ID: 0, User: root, Status: not_found"
        );

        let compact = format_cpu_not_found_prose(false, 42, "bash", None, None, None, None);
        assert_eq!(compact, "Type: cpu, PID: 42, Comm: bash, Status: not_found");
    }

    // test the system-wide CPU summary builder: 100% = all cores busy, with the core
    // count and busy delta rendered alongside the percentage
    #[test]
    fn test_format_system_cpu_prose() {
        let summary = format_system_cpu_prose(25.0, 4, 1000.0);
        assert_eq!(
            summary,
            "Type: cpu, CPU: 25.00%, CPUs: 4, Busy Delta: 1000.00 ms"
        );
    }

    // test the per-process GPU plain-text builder in both modes
    #[test]
    fn test_format_gpu_prose() {
        let verbose = format_gpu_prose(
            true,
            42,
            "nvidia-smi",
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            0,
            "GPU-1",
            60,
            25,
            10,
            5,
        );
        assert_eq!(
            verbose,
            "Type: gpu, PID: 42, Comm: nvidia-smi, Parent PID: 1, Parent Comm: systemd, User ID: 0, User: root, GPU: 0, GPU UUID: GPU-1, SM: 60%, VRAM: 25%, Encoder: 10%, Decoder: 5%"
        );

        let compact = format_gpu_prose(
            false,
            42,
            "nvidia-smi",
            None,
            None,
            None,
            None,
            0,
            "GPU-1",
            60,
            25,
            10,
            5,
        );
        assert_eq!(
            compact,
            "Type: gpu, PID: 42, Comm: nvidia-smi, GPU: 0, GPU UUID: GPU-1, SM: 60%, VRAM: 25%, Encoder: 10%, Decoder: 5%"
        );
    }

    // test the per-GPU summary builder, in particular that the temperature renders with a
    // degree symbol and no space before it
    #[test]
    fn test_format_gpu_summary_prose() {
        let summary = format_gpu_summary_prose("0", 90, 80, 4096, 30, 20, Some(65));
        assert_eq!(
            summary,
            "Type: gpu, GPU: 0, Utilization: 90%, VRAM: 80%, VRAM Used: 4096 MB, Encoder: 30%, Decoder: 20%, Temperature: 65°C"
        );
    }

    // test the IO plain-text builder in both modes
    #[test]
    fn test_format_io_prose() {
        let verbose = format_io_prose(
            true,
            42,
            "bash",
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            100,
            50,
            1024,
            512,
            12,
            UniqueInodes::Exact(10),
        );
        assert_eq!(
            verbose,
            "Type: io, PID: 42, Comm: bash, Parent PID: 1, Parent Comm: systemd, User ID: 0, User: root, State: sleeping, Read Count: 100, Write Count: 50, Read: 1024 MB, Write: 512 MB, Open FDs: 12, Unique Inodes: 10"
        );

        let compact = format_io_prose(
            false,
            42,
            "bash",
            None,
            None,
            None,
            None,
            None,
            100,
            50,
            1024,
            512,
            12,
            UniqueInodes::Exact(10),
        );
        assert_eq!(
            compact,
            "Type: io, PID: 42, Comm: bash, Read Count: 100, Write Count: 50, Read: 1024 MB, Write: 512 MB, Open FDs: 12, Unique Inodes: 10"
        );
    }

    // test the major-faults plain-text builder in both modes
    #[test]
    fn test_format_faults_prose() {
        let verbose = format_faults_prose(
            true,
            42,
            "bash",
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            1234,
            5678,
        );
        assert_eq!(
            verbose,
            "Type: fault, PID: 42, Comm: bash, Parent PID: 1, Parent Comm: systemd, User ID: 0, User: root, State: sleeping, Major Faults: 1234, Child Major Faults: 5678"
        );

        let compact =
            format_faults_prose(false, 42, "bash", None, None, None, None, None, 1234, 5678);
        assert_eq!(
            compact,
            "Type: fault, PID: 42, Comm: bash, Major Faults: 1234, Child Major Faults: 5678"
        );
    }

    // test the memory plain-text builder in both modes
    #[test]
    fn test_format_mem_prose() {
        let verbose = format_mem_prose(
            true,
            42,
            "bash",
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            128,
            32768,
            256,
            1024,
            64,
            32,
        );
        assert_eq!(
            verbose,
            "Type: mem, PID: 42, Comm: bash, Parent PID: 1, Parent Comm: systemd, User ID: 0, User: root, State: sleeping, RSS: 128 MB (32768 pages), Peak RSS: 256 MB, Virtual Size: 1024 MB, Shared: 64 MB, Data + Stack: 32 MB"
        );

        let compact = format_mem_prose(
            false, 42, "bash", None, None, None, None, None, 128, 32768, 256, 1024, 64, 32,
        );
        assert_eq!(
            compact,
            "Type: mem, PID: 42, Comm: bash, RSS: 128 MB (32768 pages), Peak RSS: 256 MB, Virtual Size: 1024 MB, Shared: 64 MB, Data + Stack: 32 MB"
        );
    }

    // test the socket plain-text builder in both modes, including the MB conversion of
    // the byte counters performed by the caller
    #[test]
    fn test_format_socket_prose() {
        let stats = NetStats {
            tcp_established: 5,
            tcp_syn_recv: 1,
            tcp_close_wait: 2,
            tcp_time_wait: 3,
            tcp_fin_wait: 4,
            udp_sockets: 6,
            bytes_sent: 10 * 1024 * 1024,
            bytes_recv: 20 * 1024 * 1024,
            packets_sent: 100,
            packets_recv: 200,
        };

        let verbose = format_socket_prose(
            true,
            42,
            "sshd",
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            "eth0",
            "192.168.1.10",
            "aa:bb:cc:dd:ee:ff",
            &stats,
            10,
            20,
        );
        assert_eq!(
            verbose,
            "Type: sock, PID: 42, Comm: sshd, Parent PID: 1, Parent Comm: systemd, User ID: 0, User: root, State: sleeping, NIC: eth0, IP: 192.168.1.10, MAC: aa:bb:cc:dd:ee:ff, Established: 5, Syn Recv: 1, Close Wait: 2, Fin Wait: 4, Time Wait: 3, UDP: 6, Sent: 10 MB, Received: 20 MB, Packets Sent: 100, Packets Received: 200"
        );

        let compact = format_socket_prose(
            false,
            42,
            "sshd",
            None,
            None,
            None,
            None,
            None,
            "eth0",
            "192.168.1.10",
            "aa:bb:cc:dd:ee:ff",
            &stats,
            10,
            20,
        );
        assert_eq!(
            compact,
            "Type: sock, PID: 42, Comm: sshd, NIC: eth0, IP: 192.168.1.10, MAC: aa:bb:cc:dd:ee:ff, Established: 5, Syn Recv: 1, Close Wait: 2, Fin Wait: 4, Time Wait: 3, UDP: 6, Sent: 10 MB, Received: 20 MB, Packets Sent: 100, Packets Received: 200"
        );
    }

    // test that evict_stale_pids drops tracking state for PIDs no longer live, leaves
    // still-live PIDs untouched, and is a no-op when everything is still live -
    // regression test for the CHANGELOG v1.0.18 memory-growth-leak fix (stale PIDs were
    // never dropped from these maps, so they grew unbounded on a long-running host)
    #[test]
    fn test_evict_stale_pids() {
        use std::collections::{HashMap, HashSet};

        let mut last_pid_times: HashMap<u32, u64> = HashMap::from([(1, 100), (2, 200), (3, 300)]);
        let mut pid_stats: HashMap<u32, PidStats> =
            HashMap::from([(1, PidStats::default()), (2, PidStats::default())]);

        // pid 3 has left the live set (and was never in pid_stats to begin with -
        // e.g. a process that only ever got one poll before exiting)
        let live_pids: HashSet<u32> = HashSet::from([1, 2]);
        evict_stale_pids(&mut last_pid_times, &mut pid_stats, &live_pids);

        assert_eq!(
            last_pid_times.keys().copied().collect::<HashSet<_>>(),
            HashSet::from([1, 2]),
            "pid 3 should be evicted from last_pid_times"
        );
        assert_eq!(
            pid_stats.keys().copied().collect::<HashSet<_>>(),
            HashSet::from([1, 2]),
            "pid_stats should be untouched for still-live pids"
        );

        // a second call with the same live set is a no-op - nothing further is evicted
        evict_stale_pids(&mut last_pid_times, &mut pid_stats, &live_pids);
        assert_eq!(last_pid_times.len(), 2);
        assert_eq!(pid_stats.len(), 2);

        // evicting down to an empty live set drops everything
        evict_stale_pids(&mut last_pid_times, &mut pid_stats, &HashSet::new());
        assert!(last_pid_times.is_empty());
        assert!(pid_stats.is_empty());
    }

    // test that build_found_entry converts ticks to ns correctly, treats a missing prior
    // sample as a zero delta (the first-sample-spike fix covered end-to-end by
    // test_calc_delta), and accumulates running avg/max correctly across repeated samples
    #[test]
    fn test_build_found_entry_delta_and_accumulation() {
        use std::collections::HashMap;

        use procfs::process::Process;

        let pid = std::process::id();
        let stat = Process::new(pid as i32)
            .and_then(|p| p.stat())
            .expect("stat should succeed for the current process");
        let ticks_per_second = procfs::ticks_per_second();
        let expected_cpu_time = (stat.utime + stat.stime) * 1_000_000_000 / ticks_per_second;
        let interval_ns = 1_000_000_000u64;

        let mut last_pid_times: HashMap<u32, u64> = HashMap::new();
        // seed a "last" of 0 so the first call sees the full cpu_time as its delta
        last_pid_times.insert(pid, 0);
        let mut pid_stats = HashMap::new();

        let e1 = build_found_entry(
            pid,
            stat.clone(),
            None,
            None,
            ticks_per_second,
            interval_ns,
            &mut last_pid_times,
            &mut pid_stats,
        );
        assert_eq!(e1.cpu_time, expected_cpu_time);
        assert_eq!(e1.delta, expected_cpu_time);
        let expected_percent1 = calc_cpu_percent(expected_cpu_time, interval_ns);
        assert_eq!(e1.cpu_percent, expected_percent1);
        assert_eq!(e1.avg_cpu_percent, expected_percent1);
        assert_eq!(e1.max_cpu_percent, expected_percent1);
        assert_eq!(last_pid_times[&pid], expected_cpu_time);

        // second sample of the identical stat snapshot -> zero elapsed cpu time, so cpu%
        // drops to 0 while avg reflects both samples and max holds the first sample's peak
        let e2 = build_found_entry(
            pid,
            stat.clone(),
            None,
            None,
            ticks_per_second,
            interval_ns,
            &mut last_pid_times,
            &mut pid_stats,
        );
        assert_eq!(e2.delta, 0);
        assert_eq!(e2.cpu_percent, 0.0);
        assert_eq!(e2.avg_cpu_percent, expected_percent1 / 2.0);
        assert_eq!(e2.max_cpu_percent, expected_percent1);
    }

    fn zero_execve_event() -> ExecveEvent {
        ExecveEvent {
            timestamp: 0,
            argv: [[0u8; ARG_SIZE]; ARG_COUNT],
            envp: [[0u8; ENV_SIZE]; ENV_COUNT],
            pid: 42,
            gid: 100,
            uid: 1000,
            tgid: 42,
            command: [0u8; 16],
            filename: [0u8; LEN_MAX_PATH],
        }
    }

    // Debug of a fully zeroed event must not panic: the old two-pass count/write logic
    // underflowed `item_count - 1` when the first scratch slot was already the NUL
    // terminator (panic in debug builds, garbage output in release).
    #[test]
    fn test_execve_event_debug_zeroed() {
        let evt = zero_execve_event();
        let s = format!("{:?}", evt);
        let expected = "{\"filename\": \"\", \"command\": \"\", \"uid\": \"1000\", \"pid\": \"42\", \"gid\": \"100\", \"tgid\": \"42\", \"args\": [], \"envs\": []}";
        assert_eq!(s, expected);
    }

    // Debug of a populated event renders args and envs in order, NUL-padded to the
    // fixed slot sizes, joined with ", ".
    #[test]
    fn test_execve_event_debug_populated() {
        let mut evt = zero_execve_event();
        evt.argv[0][..2].copy_from_slice(b"-c");
        evt.argv[1][..4].copy_from_slice(b"echo");
        evt.envp[0][..5].copy_from_slice(b"PATH=");
        let s = format!("{:?}", evt);
        let expected = "{\"filename\": \"\", \"command\": \"\", \"uid\": \"1000\", \"pid\": \"42\", \"gid\": \"100\", \"tgid\": \"42\", \"args\": [\"-c\", \"echo\"], \"envs\": [\"PATH=\"]}";
        assert_eq!(s, expected);
    }

    // Invalid UTF-8 in a scratch slot used to panic via `.chars().nth(0).unwrap()`
    // (from_utf8 fails -> unwrap_or_default -> empty string). The list must instead
    // end at the first unparseable slot without panicking.
    #[test]
    fn test_execve_event_debug_invalid_utf8() {
        let mut evt = zero_execve_event();
        evt.argv[0][..2].copy_from_slice(b"-c");
        evt.argv[1][0] = 0xFF; // invalid UTF-8 start byte in the second slot
        let s = format!("{:?}", evt);
        assert!(s.contains("\"args\": [\"-c"));
        assert!(!s.contains("echo"));
        assert!(s.contains("\"envs\": []"));
    }

    // Display must survive the same zeroed/invalid-UTF-8 inputs without panicking.
    #[test]
    fn test_execve_event_display_zeroed() {
        let evt = zero_execve_event();
        let s = format!("{}", evt);
        let expected =
            "filename: , command: , uid: 1000, pid: 42, gid: 100, tgid: 42, args: [], envs: []";
        assert_eq!(s, expected);
    }

    #[test]
    fn test_execve_event_display_populated() {
        let mut evt = zero_execve_event();
        evt.argv[0][..2].copy_from_slice(b"-c");
        evt.argv[1][..4].copy_from_slice(b"echo");
        evt.envp[0][..5].copy_from_slice(b"PATH=");
        let s = format!("{}", evt);
        let expected = "filename: , command: , uid: 1000, pid: 42, gid: 100, tgid: 42, args: [-c,echo,], envs: [PATH=,]";
        assert_eq!(s, expected);
    }

    #[test]
    fn test_execve_event_display_invalid_utf8() {
        let mut evt = zero_execve_event();
        evt.argv[0][0] = 0xFF;
        let s = format!("{}", evt);
        assert!(s.contains("args: []"));
        assert!(s.contains("envs: []"));
    }

    // helper shared by the JSON-validity tests: every format_*_json builder must emit a
    // document that serde_json can parse back, so each one gets a parse assertion here
    fn assert_valid_json(json: &str) {
        serde_json::from_str::<serde_json::Value>(json)
            .unwrap_or_else(|e| panic!("builder emitted invalid JSON: {e}\njson: {json}"));
    }

    // every CPU JSON builder emits parseable documents in both verbose and compact modes,
    // including for a comm containing quotes/backslashes/control chars, and the escaped
    // value round-trips through the parser unchanged
    #[test]
    fn test_cpu_json_valid() {
        let hostile = "ba\"sh\\\u{1b}[31m";

        let verbose = format_cpu_json(
            true,
            42,
            hostile,
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            1234.5,
            56.25,
            12.5,
            7.25,
            90.0,
        );
        assert_valid_json(&verbose);
        // verbose mode carries the owner/state/accumulation fields with their values
        let parsed_verbose: serde_json::Value = serde_json::from_str(&verbose).unwrap();
        assert_eq!(parsed_verbose["PPID"], 1);
        assert_eq!(parsed_verbose["UID"], "0");
        assert_eq!(parsed_verbose["State"], "S");
        assert_eq!(parsed_verbose["Total_Time_ms"], 1234.5);
        assert_eq!(parsed_verbose["Delta_Time_ms"], 56.25);

        let compact = format_cpu_json(
            false, 42, hostile, None, None, None, None, None, 0.0, 0.0, 12.5, 7.25, 90.0,
        );
        assert_valid_json(&compact);
        let parsed: serde_json::Value = serde_json::from_str(&compact).unwrap();
        assert_eq!(parsed["Comm"], hostile);
        assert_eq!(parsed["Type"], "cpu");
        // the numeric percentage fields survive the {:.2} formatting unchanged
        assert_eq!(parsed["CPU%"], 12.5);
        assert_eq!(parsed["Avg_CPU%"], 7.25);
        assert_eq!(parsed["Max_CPU%"], 90.0);

        let not_found_verbose = format_cpu_not_found_json(
            true,
            42,
            hostile,
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
        );
        assert_valid_json(&not_found_verbose);

        let not_found_compact =
            format_cpu_not_found_json(false, 42, hostile, None, None, None, None);
        assert_valid_json(&not_found_compact);

        let system = format_system_cpu_json(42.5, 8, 1234.5);
        assert_valid_json(&system);
    }

    // the GPU builders must emit parseable documents in both modes; the summary in
    // particular must quote the NVML UUID-style GPU_ID (regression: the old unquoted
    // interpolation emitted invalid JSON for UUID ids)
    #[test]
    fn test_gpu_json_valid() {
        let hostile = "nvidia-smi\"\\\u{1b}";

        let verbose = format_gpu_process_json(
            true,
            42,
            hostile,
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            0,
            "GPU-1",
            60,
            25,
            10,
            5,
        );
        assert_valid_json(&verbose);
        // verbose mode carries the owner fields with their values
        let parsed_verbose: serde_json::Value = serde_json::from_str(&verbose).unwrap();
        assert_eq!(parsed_verbose["PPID"], 1);
        assert_eq!(parsed_verbose["UID"], "0");
        assert_eq!(parsed_verbose["Username"], "root");
        assert_eq!(parsed_verbose["GPU_ID"], 0);

        let compact = format_gpu_process_json(
            false, 42, hostile, None, None, None, None, 0, "GPU-1", 60, 25, 10, 5,
        );
        assert_valid_json(&compact);
        let parsed: serde_json::Value = serde_json::from_str(&compact).unwrap();
        assert_eq!(parsed["Comm"], hostile);

        let uuid = "GPU-6e6f2c5a-6c1e-8b3a-4a2f-0d2c1b4a9e8f";
        let summary = format_gpu_summary_json(0, uuid, 90, 80, 4096, 30, 20, Some(65));
        assert_valid_json(&summary);
        let parsed: serde_json::Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(parsed["GPU_ID"], uuid);
        assert_eq!(parsed["Temperature_C"], 65);
    }

    // the IO JSON builder emits parseable documents in both modes, with the hostile
    // comm escaping through the parser unchanged
    #[test]
    fn test_io_json_valid() {
        let hostile = "bash\"\\\u{1b}[31m";

        let verbose = format_io_json(
            true,
            42,
            hostile,
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            100,
            50,
            1024,
            512,
            12,
            UniqueInodes::Exact(10),
        );
        assert_valid_json(&verbose);
        // verbose mode carries the owner and state fields with their values
        let parsed_verbose: serde_json::Value = serde_json::from_str(&verbose).unwrap();
        assert_eq!(parsed_verbose["PPID"], 1);
        assert_eq!(parsed_verbose["UID"], "0");
        assert_eq!(parsed_verbose["State"], "S");
        assert_eq!(parsed_verbose["Open_FDs"], 12);

        let compact = format_io_json(
            false,
            42,
            hostile,
            None,
            None,
            None,
            None,
            None,
            100,
            50,
            1024,
            512,
            12,
            UniqueInodes::Exact(10),
        );
        assert_valid_json(&compact);
        let parsed: serde_json::Value = serde_json::from_str(&compact).unwrap();
        assert_eq!(parsed["Comm"], hostile);
        assert_eq!(parsed["Open_FDs"], 12);
    }

    // the socket JSON builder emits parseable documents in both modes, with NIC/IP/MAC
    // strings escaping through the parser unchanged
    #[test]
    fn test_socket_json_valid() {
        let stats = NetStats {
            tcp_established: 5,
            tcp_syn_recv: 1,
            tcp_close_wait: 2,
            tcp_time_wait: 3,
            tcp_fin_wait: 4,
            udp_sockets: 6,
            bytes_sent: 10 * 1024 * 1024,
            bytes_recv: 20 * 1024 * 1024,
            packets_sent: 100,
            packets_recv: 200,
        };
        let hostile = "sshd\"\\\u{1b}[31m";

        let verbose = format_socket_json(
            true,
            42,
            hostile,
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            "eth0",
            "192.168.1.10",
            "aa:bb:cc:dd:ee:ff",
            &stats,
            10,
            20,
        );
        assert_valid_json(&verbose);
        // verbose mode carries the owner and state fields with their values
        let parsed_verbose: serde_json::Value = serde_json::from_str(&verbose).unwrap();
        assert_eq!(parsed_verbose["PPID"], 1);
        assert_eq!(parsed_verbose["UID"], "0");
        assert_eq!(parsed_verbose["State"], "S");
        assert_eq!(parsed_verbose["ESTAB"], 5);

        let compact = format_socket_json(
            false,
            42,
            hostile,
            None,
            None,
            None,
            None,
            None,
            "eth0",
            "192.168.1.10",
            "aa:bb:cc:dd:ee:ff",
            &stats,
            10,
            20,
        );
        assert_valid_json(&compact);
        let parsed: serde_json::Value = serde_json::from_str(&compact).unwrap();
        assert_eq!(parsed["Comm"], hostile);
        assert_eq!(parsed["MAC"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(parsed["ESTAB"], 5);
    }

    // the faults and memory JSON builders emit parseable documents in both modes
    #[test]
    fn test_faults_and_mem_json_valid() {
        let hostile = "bash\"\\\u{1b}";

        let faults_verbose = format_faults_json(
            true,
            42,
            hostile,
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            1234,
            5678,
        );
        assert_valid_json(&faults_verbose);
        // verbose mode carries the owner and state fields with their values
        let parsed_faults_verbose: serde_json::Value =
            serde_json::from_str(&faults_verbose).unwrap();
        assert_eq!(parsed_faults_verbose["PPID"], 1);
        assert_eq!(parsed_faults_verbose["UID"], "0");
        assert_eq!(parsed_faults_verbose["State"], "S");
        assert_eq!(parsed_faults_verbose["Maj_Faults"], 1234);

        let faults_compact =
            format_faults_json(false, 42, hostile, None, None, None, None, None, 1234, 5678);
        assert_valid_json(&faults_compact);

        let mem_verbose = format_mem_json(
            true,
            42,
            hostile,
            Some(1),
            Some("systemd"),
            Some(0),
            Some("root"),
            Some('S'),
            128,
            32768,
            256,
            1024,
            64,
            32,
        );
        assert_valid_json(&mem_verbose);
        // verbose mode carries the owner and state fields with their values
        let parsed_mem_verbose: serde_json::Value = serde_json::from_str(&mem_verbose).unwrap();
        assert_eq!(parsed_mem_verbose["PPID"], 1);
        assert_eq!(parsed_mem_verbose["UID"], "0");
        assert_eq!(parsed_mem_verbose["State"], "S");
        assert_eq!(parsed_mem_verbose["RSS_MB"], 128);

        let mem_compact = format_mem_json(
            false, 42, hostile, None, None, None, None, None, 128, 32768, 256, 1024, 64, 32,
        );
        assert_valid_json(&mem_compact);
        let parsed: serde_json::Value = serde_json::from_str(&mem_compact).unwrap();
        assert_eq!(parsed["Comm"], hostile);
        assert_eq!(parsed["RSS_MB"], 128);
    }

    // the shell and execve event JSON builders emit parseable documents when the
    // free-form command/entry/args/envs contain quotes, backslashes, and control chars
    #[test]
    fn test_shell_and_execve_json_valid() {
        let hostile_entry = "echo \"hi\" \\\u{1b}[31m";

        let shell = format_shell_event_json(
            "node1",
            "dmcgee",
            hostile_entry,
            "bash -c 'x'",
            1000,
            42,
            100,
            42,
            "2026-08-13_10:00:00",
        );
        assert_valid_json(&shell);
        let parsed: serde_json::Value = serde_json::from_str(&shell).unwrap();
        // every schema field round-trips with its exact value
        assert_eq!(parsed["application"], "panhandle");
        assert_eq!(parsed["hostname"], "node1");
        assert_eq!(parsed["moniker"], "dmcgee");
        assert_eq!(parsed["entry"], hostile_entry);
        assert_eq!(parsed["command"], "bash -c 'x'");
        assert_eq!(parsed["uid"], 1000);
        assert_eq!(parsed["pid"], 42);
        assert_eq!(parsed["gid"], 100);
        assert_eq!(parsed["tgid"], 42);
        assert_eq!(parsed["ts_utc"], "2026-08-13_10:00:00");

        let execve = format_execve_event_json(
            "node1",
            "dmcgee",
            "/bin/echo",
            "echo \"hi\"",
            1000,
            42,
            100,
            42,
            &["-c", "\"quoted\""],
            &["PATH=/usr/bin", "TERM=\u{1b}[31m"],
            "2026-08-13_10:00:00",
        );
        assert_valid_json(&execve);
        let parsed: serde_json::Value = serde_json::from_str(&execve).unwrap();
        // every schema field round-trips with its exact value
        assert_eq!(parsed["application"], "panhandle");
        assert_eq!(parsed["hostname"], "node1");
        assert_eq!(parsed["moniker"], "dmcgee");
        assert_eq!(parsed["filename"], "/bin/echo");
        assert_eq!(parsed["command"], "echo \"hi\"");
        assert_eq!(parsed["uid"], 1000);
        assert_eq!(parsed["pid"], 42);
        assert_eq!(parsed["gid"], 100);
        assert_eq!(parsed["tgid"], 42);
        assert_eq!(parsed["args"], serde_json::json!(["-c", "\"quoted\""]));
        assert_eq!(
            parsed["envs"],
            serde_json::json!(["PATH=/usr/bin", "TERM=\u{1b}[31m"])
        );
        assert_eq!(parsed["ts_utc"], "2026-08-13_10:00:00");
    }

    // test that Readline's Display impl renders the fixed schema, trimming the trailing
    // nulls that pad the fixed-size byte arrays (and any surrounding whitespace), while
    // a zeroed struct still renders a complete, parseable line
    #[test]
    fn test_readline_display() {
        let mut entry = [0u8; ARG_SIZE];
        let text = b"ls -la";
        entry[..text.len()].copy_from_slice(text);
        let mut command = [0u8; 16];
        command[..4].copy_from_slice(b"bash");

        let line = Readline {
            timestamp: 1000,
            uid: 1000,
            gid: 100,
            pid: 42,
            tgid: 42,
            command,
            entry,
        };
        assert_eq!(
            line.to_string(),
            "entry: ls -la, command: bash, uid: 1000, pid: 42, gid: 100, tgid: 42"
        );

        let zeroed = Readline {
            timestamp: 0,
            uid: 0,
            gid: 0,
            pid: 0,
            tgid: 0,
            command: [0u8; 16],
            entry: [0u8; ARG_SIZE],
        };
        assert_eq!(
            zeroed.to_string(),
            "entry: , command: , uid: 0, pid: 0, gid: 0, tgid: 0"
        );
    }

    // --- validate_syscalls: unknown --syscalls values are rejected at startup rather
    // than silently blocking nothing ---

    #[test]
    fn test_validate_syscalls() {
        let ok = ["open", "openat", "creat", "execve"].map(String::from);
        assert!(validate_syscalls(&ok).is_ok());
        assert!(validate_syscalls(&[]).is_ok());

        let typo = ["execve", "exec"].map(String::from);
        let err = validate_syscalls(&typo).unwrap_err();
        assert!(err.contains("'exec'"), "{err}");
        assert!(err.contains("open, openat, creat, execve"), "{err}");
    }

    // test that parent names are looked up once per parent and then served from the
    // per-poll cache, with "unknown" (also cached) for a pid that doesn't exist
    #[test]
    fn test_cached_parent_comm() {
        let mut cache = std::collections::HashMap::new();
        cache.insert(4242, "cached-shell".to_string());
        assert_eq!(cached_parent_comm(&mut cache, 4242), "cached-shell");

        assert_eq!(cached_parent_comm(&mut cache, u32::MAX), "unknown");
        assert_eq!(cache.get(&u32::MAX).map(String::as_str), Some("unknown"));

        let own_pid = std::process::id();
        let own_name = cached_parent_comm(&mut cache, own_pid);
        assert!(!own_name.is_empty() && own_name != "unknown");
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn test_panhandle_config_default() {
        let config = PanhandleConfig::default();
        assert_eq!(config.shells, 0);
        assert_eq!(config.exclude_min_uid, 0);
        assert_eq!(config.exclude_max_uid, 0);
        assert_eq!(config.include_enabled, 0);
        assert_eq!(config.include_uids, [0u32; UID_COUNT]);
    }

    // --- ConfigArgs/RawArgs: every bool flag defaults to false, no accidental "always-on" field ---

    #[test]
    fn test_config_args_default_all_flags_false() {
        let config = ConfigArgs::default();
        assert!(!config.bash);
        assert!(!config.debug);
        assert!(!config.syscall_execve);
        assert!(!config.json);
        assert!(!config.verbose);
        assert!(!config.zsh);
        assert!(!config.quiet);
        assert!(!config.shells);
        assert!(!config.socket);
        assert!(!config.io);
        assert!(!config.cpu);
        assert!(!config.gpu);
        assert!(!config.memory);
    }

    #[test]
    fn test_raw_args_default_all_flags_false() {
        let args = RawArgs::default();
        assert!(!args.bash);
        assert!(!args.debug);
        assert!(!args.syscall_execve);
        assert!(!args.json);
        assert!(!args.verbose);
        assert!(!args.zsh);
        assert!(!args.quiet);
        assert!(!args.shells);
        assert!(!args.socket);
        assert!(!args.io);
        assert!(!args.cpu);
        assert!(!args.gpu);
        assert!(!args.memory);
        assert_eq!(args.poll, None);
        assert_eq!(args.executables, None);
        assert!(args.output.is_none());
    }

    // --- monitor_process_bounds::format_bound_{prose,json}: no prior coverage at all ---

    #[test]
    fn test_format_bound_prose() {
        let verbose = format_bound_prose(
            BoundFields::All,
            true,
            42,
            "bash",
            Some(1),
            Some("systemd"),
            [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120],
        );
        assert_eq!(
            verbose,
            "Type: bound, PID: 42, Comm: bash, Parent PID: 1, Parent Comm: systemd, \
            CPU Wait Count: 10, CPU Wait Time MS: 20, Voluntary Ctx Switches: 30, Nonvoluntary Ctx Switches: 40, \
            BlkIO Wait Count: 50, BlkIO Wait Time MS: 60, \
            Swapin Wait Count: 70, Swapin Wait Time MS: 80, \
            Page Wait Count: 90, Page Wait Time MS: 100, \
            Network Wait Count: 110, Network Wait Time MS: 120"
        );

        let compact = format_bound_prose(
            BoundFields::All,
            false,
            42,
            "bash",
            None,
            None,
            [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120],
        );
        assert_eq!(
            compact,
            "Type: bound, PID: 42, Comm: bash, \
            CPU Wait Count: 10, CPU Wait Time MS: 20, Voluntary Ctx Switches: 30, Nonvoluntary Ctx Switches: 40, \
            BlkIO Wait Count: 50, BlkIO Wait Time MS: 60, \
            Swapin Wait Count: 70, Swapin Wait Time MS: 80, \
            Page Wait Count: 90, Page Wait Time MS: 100, \
            Network Wait Count: 110, Network Wait Time MS: 120"
        );
    }

    #[test]
    fn test_format_bound_json() {
        let verbose = format_bound_json(
            BoundFields::All,
            true,
            42,
            "bash",
            Some(1),
            Some("systemd"),
            [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120],
        );
        assert_eq!(
            verbose,
            "{\"Type\": \"bound\", \"PID\": 42, \"Comm\": \"bash\", \"PPID\": 1, \"Parent_Comm\": \"systemd\", \
            \"CPU_Wait_Count\": 10, \"CPU_Wait_Time_MS\": 20, \"Voluntary_Ctx_Switches\": 30, \"Nonvoluntary_Ctx_Switches\": 40, \
            \"BlkIO_Wait_Count\": 50, \"BlkIO_Wait_Time_MS\": 60, \
            \"Swapin_Wait_Count\": 70, \"Swapin_Wait_Time_MS\": 80, \
            \"Page_Wait_Count\": 90, \"Page_Wait_Time_MS\": 100, \
            \"Network_Wait_Count\": 110, \"Network_Wait_Time_MS\": 120}"
        );

        let compact = format_bound_json(
            BoundFields::All,
            false,
            42,
            "bash",
            None,
            None,
            [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120],
        );
        assert_eq!(
            compact,
            "{\"Type\": \"bound\", \"PID\": 42, \"Comm\": \"bash\", \
            \"CPU_Wait_Count\": 10, \"CPU_Wait_Time_MS\": 20, \"Voluntary_Ctx_Switches\": 30, \"Nonvoluntary_Ctx_Switches\": 40, \
            \"BlkIO_Wait_Count\": 50, \"BlkIO_Wait_Time_MS\": 60, \
            \"Swapin_Wait_Count\": 70, \"Swapin_Wait_Time_MS\": 80, \
            \"Page_Wait_Count\": 90, \"Page_Wait_Time_MS\": 100, \
            \"Network_Wait_Count\": 110, \"Network_Wait_Time_MS\": 120}"
        );

        // comm containing characters that need JSON escaping must come through json_quoted
        let escaped = format_bound_json(BoundFields::All, false, 7, "a\"b", None, None, [0; 12]);
        assert!(escaped.contains("\"Comm\": \"a\\\"b\""));
    }

    // --- --cgroup: config-file parsing and CLI-vs-config merge precedence ---

    #[tokio::test]
    async fn test_load_config_args_cgroup_field() {
        let temp_dir = tempfile::tempdir().unwrap();
        let temp_path = temp_dir.path().join("cgroup.yaml");
        std::fs::write(
            &temp_path,
            "syscalls: [execve]\ncomm_deny: [sshd]\ncgroup: /sys/fs/cgroup/myjob.slice\n",
        )
        .unwrap();

        let result = load_config_args(temp_path.to_string_lossy().to_string())
            .await
            .expect("valid config with a cgroup field should load");

        assert_eq!(
            result.cgroup,
            Some(std::path::PathBuf::from("/sys/fs/cgroup/myjob.slice"))
        );
    }

    // config files accept include_uid as numbers, strings, or a mix (normalized to
    // strings for the shared validation); negatives pass through so validation can
    // reject them with its usual message
    #[tokio::test]
    async fn test_load_config_args_include_uid_numbers_or_strings() {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [
            ("uids.json", r#"{"include_uid": [1000, "1001", -5]}"#),
            ("uids.yaml", "include_uid: [1000, \"1001\", -5]\n"),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, body).unwrap();
            let config = load_config_args(path.to_string_lossy().to_string())
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                config.include_uid,
                Some(vec![
                    "1000".to_string(),
                    "1001".to_string(),
                    "-5".to_string()
                ]),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn test_merge_args_cgroup_cli_overrides_config() {
        let config = ConfigArgs {
            cgroup: Some(std::path::PathBuf::from("/sys/fs/cgroup/from-config")),
            ..Default::default()
        };
        let cli = RawArgs {
            cgroup: Some(std::path::PathBuf::from("/sys/fs/cgroup/from-cli")),
            ..Default::default()
        };

        let merged = merge_args(cli, config).await;
        assert_eq!(
            merged.cgroup,
            Some(std::path::PathBuf::from("/sys/fs/cgroup/from-cli"))
        );
    }

    #[tokio::test]
    async fn test_merge_args_cgroup_preserved_from_config_when_cli_unset() {
        let config = ConfigArgs {
            cgroup: Some(std::path::PathBuf::from("/sys/fs/cgroup/from-config")),
            ..Default::default()
        };
        let cli = RawArgs::default();

        let merged = merge_args(cli, config).await;
        assert_eq!(
            merged.cgroup,
            Some(std::path::PathBuf::from("/sys/fs/cgroup/from-config"))
        );
    }

    #[test]
    fn test_merge_provenance_cgroup() {
        let cli = RawArgs {
            cgroup: Some(std::path::PathBuf::from("/sys/fs/cgroup/x")),
            ..Default::default()
        };
        let config = ConfigArgs::default();

        let provenance = merge_provenance(&cli, &config);
        assert!(provenance.contains(&"cgroup=cli".to_string()));
    }

    // --- apply_net_wait_events: userspace accumulation of NetWaitEvent deltas, the
    // fix for network_bound.rs's NET_WAIT cross-CPU lost-update race (see
    // NetWaitEvent's doc comment) ---

    #[test]
    fn test_apply_net_wait_event_accumulates_per_pid() {
        let net_wait: SharedNetWaitMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

        apply_net_wait_events(&net_wait, &[NetWaitEvent::new(42, 1_000_000)]);
        apply_net_wait_events(&net_wait, &[NetWaitEvent::new(42, 2_000_000)]);
        apply_net_wait_events(&net_wait, &[NetWaitEvent::new(7, 500_000)]);

        let map = net_wait.lock().unwrap();
        let stat42 = map.get(&42).expect("pid 42 should have an entry");
        assert_eq!(stat42.count, 2);
        assert_eq!(stat42.total_ns, 3_000_000);

        let stat7 = map.get(&7).expect("pid 7 should have an entry");
        assert_eq!(stat7.count, 1);
        assert_eq!(stat7.total_ns, 500_000);
    }

    #[test]
    fn test_apply_net_wait_event_unknown_pid_absent() {
        let net_wait: SharedNetWaitMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        apply_net_wait_events(&net_wait, &[NetWaitEvent::new(1, 100)]);

        let map = net_wait.lock().unwrap();
        assert!(map.get(&2).is_none());
    }
}

// Tests for the output pipeline, config, and validation fixes: NUL-cut decoding, the
// UID cache, syslog/HTTP delivery, the output queue, and argument validation.
#[cfg(test)]
mod output_pipeline_tests {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use panhandle_common::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use crate::{helpers::*, input_configs::*};

    #[test]
    fn test_decode_c_string_cuts_at_first_nul_before_decoding() {
        // stale, invalid UTF-8 scratch data after the NUL must not erase the field
        let buf = *b"/usr/bin/ls\0\xff\xfe junk\0\0";
        assert_eq!(decode_c_string(&buf), "/usr/bin/ls");

        // no NUL at all: the whole buffer is the string
        assert_eq!(decode_c_string(b"abc"), "abc");

        // a multi-byte char cut off at the end of the buffer keeps the rest
        let cut = [b'h', b'i', 0xC3];
        assert_eq!(decode_c_string(&cut), "hi\u{FFFD}");

        // all zero / leading NUL is an empty string
        assert_eq!(decode_c_string(&[0u8; 8]), "");
        assert_eq!(decode_c_string(b"\0abc"), "");
    }

    #[test]
    fn test_decode_c_string_slots_skips_empty_and_trims() {
        let mut slots = [[0u8; 8]; 3];
        slots[0][..4].copy_from_slice(b" ls ");
        slots[0][5] = 0xFF; // stale data after the NUL
        slots[2][..2].copy_from_slice(b"-l");
        assert_eq!(decode_c_string_slots(&slots), vec!["ls", "-l"]);
    }

    #[test]
    fn test_render_execve_event_ignores_stale_bytes_after_nul() {
        let mut event = ExecveEvent::new_for_test();
        event.uid = u32::MAX;
        event.filename[..7].copy_from_slice(b"/bin/ls");
        event.filename[8] = 0xFF;
        event.command[..2].copy_from_slice(b"sh");
        event.command[3] = 0xFE;
        event.argv[0][..2].copy_from_slice(b"ls");
        event.argv[0][3] = 0xFF;
        event.envp[0][..6].copy_from_slice(b"HOME=/");

        let json = render_execve_event(&event, &[], "node1", true, "2026-12-01_00:00:00")
            .expect("unfiltered event is rendered");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["filename"], "/bin/ls");
        assert_eq!(value["command"], "sh");
        assert_eq!(value["args"], serde_json::json!(["ls"]));
        assert_eq!(value["envs"], serde_json::json!(["HOME=/"]));
        assert_eq!(value["moniker"], "unknown");

        let plain = render_execve_event(&event, &[], "node1", false, "ts").unwrap();
        assert!(plain.contains("filename: /bin/ls, command: sh,"), "{plain}");
        assert!(plain.contains("args: [ls,], envs: [HOME=/,]"), "{plain}");

        // the --executables filter still applies to the decoded filename
        let filter = vec!["/usr/bin/ssh".to_string()];
        assert!(render_execve_event(&event, &filter, "node1", true, "ts").is_none());
        let filter = vec!["/bin/ls".to_string()];
        assert!(render_execve_event(&event, &filter, "node1", true, "ts").is_some());
    }

    #[test]
    fn test_render_shell_event_ignores_stale_bytes_after_nul() {
        let mut event = Readline::new_for_test();
        event.uid = u32::MAX;
        event.command[..4].copy_from_slice(b"bash");
        event.command[5] = 0xFF;
        event.entry[..5].copy_from_slice(b"ls -l");
        event.entry[6] = 0xC3;
        let json = render_shell_event(&event, "node1", true, "ts");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["command"], "bash");
        assert_eq!(value["entry"], "ls -l");
        let plain = render_shell_event(&event, "node1", false, "ts");
        assert!(plain.contains("entry: ls -l, command: bash,"), "{plain}");
    }

    #[test]
    fn test_format_event_timestamp() {
        let ts = time::OffsetDateTime::from_unix_timestamp(1_796_130_245).unwrap();
        assert_eq!(format_event_timestamp(ts), "2026-12-01_13:04:05");
    }

    fn test_cache(max: usize) -> UsernameCache {
        UsernameCache::new(
            max,
            Duration::from_secs(300),
            Duration::from_secs(30),
            Duration::from_secs(60),
        )
    }

    #[test]
    fn test_username_cache_never_exceeds_max() {
        let mut cache = test_cache(8);
        let start = Instant::now();
        for uid in 0..1000u32 {
            let now = start + Duration::from_millis(uid as u64);
            let name = if uid % 3 == 0 {
                None
            } else {
                Some(format!("user{uid}"))
            };
            cache.insert(uid, name, now);
            assert!(cache.len() <= 8, "cache grew to {}", cache.len());
        }
        // the oldest entries were evicted, the newest kept
        let now = start + Duration::from_secs(1);
        assert_eq!(cache.get(999, now), Some(None));
        assert_eq!(cache.get(998, now), Some(Some("user998".to_string())));
        assert_eq!(cache.get(0, now), None);
    }

    #[test]
    fn test_username_cache_sweep_evicts_expired_entries() {
        let mut cache = test_cache(100);
        let start = Instant::now();
        for uid in 0..10 {
            cache.insert(uid, Some(format!("user{uid}")), start);
        }
        assert_eq!(cache.len(), 10);

        // nothing expires before the TTL
        cache.sweep(start + Duration::from_secs(299));
        assert_eq!(cache.len(), 10);

        // an explicit sweep after the TTL removes them all, without any lookup
        cache.sweep(start + Duration::from_secs(300));
        assert!(cache.is_empty());

        // insert also sweeps periodically, so one-off UIDs don't accumulate
        for uid in 0..10 {
            cache.insert(uid, Some(format!("user{uid}")), start);
        }
        cache.insert(
            500,
            Some("late".to_string()),
            start + Duration::from_secs(400),
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_username_cache_negative_entries_expire_sooner() {
        let mut cache = test_cache(100);
        let start = Instant::now();
        cache.insert(1, None, start);
        cache.insert(2, Some("alice".to_string()), start);

        let soon = start + Duration::from_secs(29);
        assert_eq!(cache.get(1, soon), Some(None));
        let later = start + Duration::from_secs(30);
        assert_eq!(cache.get(1, later), None, "negative entry should expire");
        assert_eq!(cache.get(2, later), Some(Some("alice".to_string())));
        assert_eq!(cache.get(2, start + Duration::from_secs(300)), None);

        // negative entries count toward the bound too
        let mut small = test_cache(2);
        for uid in 0..5 {
            small.insert(uid, None, start);
        }
        assert_eq!(small.len(), 2);
    }

    #[test]
    fn test_username_cache_resolve_uses_lookup_once_until_expiry() {
        let mut cache = test_cache(16);
        let start = Instant::now();
        let mut calls = 0;
        let mut lookup = |now| {
            cache.resolve(7, now, |_| {
                calls += 1;
                Some("bob".to_string())
            })
        };
        assert_eq!(lookup(start), "bob");
        assert_eq!(lookup(start + Duration::from_secs(10)), "bob");
        assert_eq!(lookup(start + Duration::from_secs(301)), "bob");
        assert_eq!(calls, 2);

        let mut cache = test_cache(16);
        assert_eq!(cache.resolve(9, start, |_| None), "unknown");
        assert_eq!(
            cache.resolve(9, start + Duration::from_secs(1), |_| Some("x".into())),
            "unknown",
            "cached negative result is reused"
        );
        assert_eq!(
            cache.resolve(9, start + Duration::from_secs(31), |_| Some("x".into())),
            "x"
        );
    }

    #[test]
    fn test_syslog_config_null_and_empty_mean_local() {
        let parse_yaml = |yaml: &str| -> ConfigArgs { yaml_serde::from_str(yaml).unwrap() };
        let parse_json = |json: &str| -> ConfigArgs { serde_json::from_str(json).unwrap() };
        let local = Some(vec![OutputConfig::Syslog { syslog: Some(None) }]);

        assert_eq!(parse_yaml("output:\n  - syslog:\n").output, local);
        assert_eq!(parse_yaml("output:\n  - syslog: ~\n").output, local);
        assert_eq!(parse_yaml("output:\n  - syslog: \"\"\n").output, local);
        assert_eq!(
            parse_json(r#"{"output": [{"syslog": null}]}"#).output,
            local
        );
        assert_eq!(parse_json(r#"{"output": [{"syslog": ""}]}"#).output, local);

        let remote = Some(vec![OutputConfig::Syslog {
            syslog: Some(Some("host:514/tcp".to_string())),
        }]);
        assert_eq!(
            parse_yaml("output:\n  - syslog: host:514/tcp\n").output,
            remote
        );
        assert_eq!(
            parse_json(r#"{"output": [{"syslog": "host:514/tcp"}]}"#).output,
            remote
        );

        // a null syslog entry in a config file turns syslog on, like a bare --syslog
        let args: RawArgs = parse_yaml("output:\n  - file: /tmp/x.log\n  - syslog:\n").into();
        match args.output {
            Some(OutputCommand::Output { syslog, .. }) => assert_eq!(syslog, Some(None)),
            other => panic!("unexpected output {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_load_config_args_null_syslog_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = dir.path().join("c.yaml");
        std::fs::write(&yaml, "output:\n  - syslog:\n").unwrap();
        let json = dir.path().join("c.json");
        std::fs::write(&json, r#"{"output": [{"syslog": null}]}"#).unwrap();
        for path in [yaml, json] {
            let config = load_config_args(path.to_string_lossy().to_string())
                .await
                .unwrap();
            assert_eq!(
                config.output,
                Some(vec![OutputConfig::Syslog { syslog: Some(None) }])
            );
        }
    }

    #[tokio::test]
    async fn test_load_config_args_read_error_is_returned() {
        // a directory exists but can't be read as a file
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::create_dir(&path).unwrap();
        let err = load_config_args(path.to_string_lossy().to_string())
            .await
            .unwrap_err();
        assert!(err.starts_with("Failed to read config file"), "{err}");
    }

    #[test]
    fn test_effective_include_uid_empty_is_unset() {
        assert_eq!(effective_include_uid(Some(Vec::new())), None);
        assert_eq!(effective_include_uid(None), None);
        assert_eq!(
            effective_include_uid(Some(vec!["1000".to_string()])),
            Some(vec!["1000".to_string()])
        );
    }

    #[test]
    fn test_empty_entries_rejected() {
        assert!(validate_path_length("").is_err());
        assert!(validate_comm_length("").is_err());
        assert!(validate_path_length("/etc/shadow").is_ok());
        assert!(validate_comm_length("bash").is_ok());

        let ok = vec!["a".to_string(), "b".to_string()];
        assert!(validate_no_empty_entries("--comm-deny", &ok).is_ok());
        for bad in [vec!["a".to_string(), String::new()], vec!["  ".to_string()]] {
            let err = validate_no_empty_entries("--comm-deny", &bad).unwrap_err();
            assert!(err.contains("--comm-deny"), "{err}");
        }

        // clap rejects an empty entry in a comma-separated list
        use clap::Parser;
        assert!(RawArgs::try_parse_from(["panhandle", "--comm-deny", "bash,"]).is_err());
        assert!(RawArgs::try_parse_from(["panhandle", "--block-paths", ",/etc"]).is_err());
    }

    #[test]
    fn test_blocking_options_without_syscalls() {
        let args = RawArgs {
            comm_deny: Some(vec!["bash".to_string()]),
            cgroup: Some("/sys/fs/cgroup/x".into()),
            ..Default::default()
        };
        assert_eq!(
            blocking_options_without_syscalls(&args),
            vec!["--cgroup", "--comm-deny"]
        );
        let args = RawArgs {
            syscalls: Some(vec!["open".to_string()]),
            ..args
        };
        assert!(blocking_options_without_syscalls(&args).is_empty());
        assert!(blocking_options_without_syscalls(&RawArgs::default()).is_empty());
    }

    #[test]
    fn test_redact_url_credentials() {
        assert_eq!(
            redact_url_credentials("https://user:secret@example.com:8443/path?q=1"),
            "https://***@example.com:8443/path?q=***"
        );
        assert_eq!(
            redact_url_credentials("http://token@example.com/"),
            "http://***@example.com/"
        );
        assert_eq!(
            redact_url_credentials("http://example.com/a@b"),
            "http://example.com/a@b"
        );
        assert_eq!(redact_url_credentials("not a url"), "not a url");
        assert_eq!(
            redact_url_credentials("weird://us er:p@ss@host/x"),
            "weird://***@host/x"
        );
    }

    #[test]
    fn test_truncate_with_marker() {
        assert_eq!(truncate_with_marker("short", 100), "short");
        let long = "x".repeat(5000);
        let cut = truncate_with_marker(&long, SYSLOG_UDP_MAX_MESSAGE);
        assert_eq!(cut.len(), SYSLOG_UDP_MAX_MESSAGE);
        assert!(cut.ends_with(SYSLOG_TRUNCATION_MARKER));
        // never splits a multi-byte char
        let wide = "é".repeat(2000);
        let cut = truncate_with_marker(&wide, 101);
        assert!(cut.len() <= 101);
        assert!(cut.ends_with(SYSLOG_TRUNCATION_MARKER));
    }

    #[test]
    fn test_prepare_syslog_message_per_transport() {
        let long = "y".repeat(4000);
        let udp = prepare_syslog_message(&long, SyslogTransport::Udp, false);
        assert!(udp.len() <= SYSLOG_UDP_MAX_MESSAGE);
        let tcp = prepare_syslog_message(&long, SyslogTransport::Tcp, true);
        assert_eq!(tcp.len(), long.len() + 1);
        assert!(tcp.ends_with('\n'));
        assert_eq!(
            prepare_syslog_message("a\0b", SyslogTransport::Unix, false),
            "ab"
        );
        assert_eq!(
            syslog_transport("h:514/tcp"),
            (SyslogTransport::Tcp, "h:514")
        );
        assert_eq!(
            syslog_transport("h:514/udp"),
            (SyslogTransport::Udp, "h:514")
        );
        assert_eq!(syslog_transport("/dev/log").0, SyslogTransport::Unix);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_send_syslog_udp_reuses_connection_and_truncates() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let address = format!("127.0.0.1:{}/udp", socket.local_addr().unwrap().port());

        let long = "z".repeat(10_000);
        send_syslog("host", "first", &address, &false, &false)
            .await
            .unwrap();
        send_syslog("host", &long, &address, &false, &false)
            .await
            .unwrap();

        let mut buf = [0u8; 65536];
        let (len1, src1) = socket.recv_from(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..len1]).contains("first"));
        let (len2, src2) = socket.recv_from(&mut buf).unwrap();
        let second = String::from_utf8_lossy(&buf[..len2]);
        assert!(second.ends_with(SYSLOG_TRUNCATION_MARKER), "{second}");
        assert!(len2 < 2048, "datagram of {len2} bytes");
        // both datagrams came from the same (reused) socket
        assert_eq!(src1, src2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_send_syslog_tcp_down_backs_off_instead_of_reconnecting() {
        // grab a free port, then close it so nothing is listening
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let address = format!("127.0.0.1:{port}/tcp");
        assert!(
            send_syslog("host", "a", &address, &false, &false)
                .await
                .is_err()
        );
        // a second send right away doesn't try to connect again
        let err = send_syslog("host", "b", &address, &false, &false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("next reconnect attempt"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_send_syslog_tcp_keeps_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("127.0.0.1:{}/tcp", listener.local_addr().unwrap().port());
        let accepted = Arc::new(Mutex::new(0usize));
        let received = Arc::new(Mutex::new(String::new()));
        {
            let accepted = accepted.clone();
            let received = received.clone();
            tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    *accepted.lock().unwrap() += 1;
                    let received = received.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            received
                                .lock()
                                .unwrap()
                                .push_str(&String::from_utf8_lossy(&buf[..n]));
                        }
                    });
                }
            });
        }
        for i in 0..3 {
            send_syslog("host", &format!("msg{i}"), &address, &false, &false)
                .await
                .unwrap();
        }
        for _ in 0..50 {
            if received.lock().unwrap().contains("msg2") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(received.lock().unwrap().contains("msg0"));
        assert!(received.lock().unwrap().contains("msg2"));
        assert_eq!(*accepted.lock().unwrap(), 1);
    }

    /// One request seen by `fake_http_server`.
    #[derive(Debug, Clone)]
    struct SeenRequest {
        content_type: String,
        body: String,
    }

    /// Minimal HTTP/1.1 server answering each request with the next status from
    /// `statuses` (the last one repeats), recording every request.
    async fn fake_http_server(statuses: Vec<u16>) -> (String, Arc<Mutex<Vec<SeenRequest>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ingest", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_server = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                let (headers, body_start) = loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break (String::new(), 0);
                    }
                    data.extend_from_slice(&buf[..n]);
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break (String::from_utf8_lossy(&data[..pos]).to_string(), pos + 4);
                    }
                };
                if headers.is_empty() {
                    continue;
                }
                let header = |name: &str| {
                    headers
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                        })
                        .unwrap_or_default()
                };
                let length: usize = header("content-length").parse().unwrap_or(0);
                while data.len() < body_start + length {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                }
                let index = {
                    let mut seen = seen_server.lock().unwrap();
                    seen.push(SeenRequest {
                        content_type: header("content-type"),
                        body: String::from_utf8_lossy(&data[body_start..]).to_string(),
                    });
                    seen.len() - 1
                };
                let status = statuses[index.min(statuses.len() - 1)];
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (url, seen)
    }

    #[tokio::test]
    async fn test_send_http_post_status_handling() {
        let client = reqwest::Client::new();

        // 2xx: success, one request, JSON body sent byte-for-byte
        let (url, seen) = fake_http_server(vec![204]).await;
        let body = r#"{"b":1,"a":"x"}"#;
        send_http_post(&client, &url, body, &true, &false)
            .await
            .unwrap();
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].body, body);
        assert_eq!(requests[0].content_type, "application/json");

        // 4xx: an error for JSON and text alike, and not retried
        for json in [true, false] {
            let (url, seen) = fake_http_server(vec![401]).await;
            let err = send_http_post(&client, &url, "m", &json, &false)
                .await
                .unwrap_err();
            assert_eq!(err.status().map(|s| s.as_u16()), Some(401));
            assert_eq!(seen.lock().unwrap().len(), 1);
        }

        // 5xx: retried HTTP_MAX_RETRIES times, then reported
        let (url, seen) = fake_http_server(vec![503]).await;
        let err = send_http_post(&client, &url, "m", &false, &false)
            .await
            .unwrap_err();
        assert_eq!(err.status().map(|s| s.as_u16()), Some(503));
        assert_eq!(seen.lock().unwrap().len(), 1 + HTTP_MAX_RETRIES as usize);
        assert_eq!(seen.lock().unwrap()[0].content_type, "text/plain");

        // a 5xx followed by success counts as success
        let (url, seen) = fake_http_server(vec![500, 200]).await;
        send_http_post(&client, &url, "m", &false, &false)
            .await
            .unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    fn http_sinks(url: &str) -> OutputSinks {
        OutputSinks {
            client: Some(reqwest::Client::new()),
            http: true,
            url: Arc::new(url.to_string()),
            syslog: false,
            syslog_address: Arc::new(String::new()),
            hostname: Arc::new("node1".to_string()),
            json: false,
            debug: false,
        }
    }

    #[tokio::test]
    async fn test_output_queue_keeps_order_and_flushes_on_shutdown() {
        let (url, seen) = fake_http_server(vec![200]).await;
        let (queue, worker) = spawn_output_worker(http_sinks(&url), 64, Duration::from_secs(10));
        for i in 0..5 {
            assert!(queue.push(format!("event {i}")));
        }
        worker.request_shutdown();
        worker.join.await.unwrap();
        let bodies: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.body.clone())
            .collect();
        assert_eq!(
            bodies,
            (0..5).map(|i| format!("event {i}")).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn test_output_queue_drops_when_full_and_reports() {
        let (url, seen) = fake_http_server(vec![200]).await;
        let (queue, worker) = spawn_output_worker(http_sinks(&url), 2, Duration::from_secs(10));
        // the current-thread test runtime can't run the worker until we yield, so the
        // queue fills up after two messages
        assert!(queue.push("a".to_string()));
        assert!(queue.push("b".to_string()));
        assert!(!queue.push("c".to_string()));
        assert!(!queue.push("d".to_string()));
        assert_eq!(queue.dropped(), 2);

        worker.request_shutdown();
        worker.join.await.unwrap();
        // the dropped count was reported and reset
        assert_eq!(queue.dropped(), 0);
        let bodies: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.body.clone())
            .collect();
        assert_eq!(bodies.len(), 3, "{bodies:?}");
        assert_eq!(&bodies[..2], ["a", "b"]);
        assert!(bodies[2].contains("2 events dropped"), "{}", bodies[2]);
    }

    #[test]
    fn test_saturating_increment_does_not_overflow() {
        let counter = std::sync::atomic::AtomicU64::new(u64::MAX - 1);
        saturating_increment(&counter);
        saturating_increment(&counter);
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn test_dropped_messages_report_formats() {
        let json = dropped_messages_report("node1", true, 7, 2, "ts");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["dropped"], 9);
        assert_eq!(value["dropped_events"], 7);
        assert_eq!(value["dropped_reports"], 2);
        let plain = dropped_messages_report("node1", false, 7, 2, "ts");
        assert!(plain.contains("7 events dropped, 2 reports dropped"));
    }
}

// =====================================================================================
// Monitor fixes: overflow-safe tick conversion, elapsed-time CPU%, first-sample
// handling, (pid, starttime) keying, per-interval major faults, fdinfo inode parsing,
// GPU record dedupe, and bounded lifecycle (prune on successful scan only + hard cap)
// for every long-lived per-process structure.
// =====================================================================================
#[cfg(test)]
mod monitor_fix_tests {
    use std::{
        collections::{HashMap, HashSet},
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use panhandle_common::{NetStats, NetWaitEvent, SocketStatsEvent};

    use crate::{
        monitor_cpu_usage::*, monitor_gpu_usage::*, monitor_io_usage::*, monitor_network_usage::*,
        monitor_process_bounds::*, procfs_helpers::*,
    };

    // --- item 1: tick -> ns conversion never overflows ---

    #[test]
    fn ticks_to_ns_matches_naive_for_small_values() {
        assert_eq!(ticks_to_ns(0, 100), 0);
        assert_eq!(ticks_to_ns(1, 100), 10_000_000);
        assert_eq!(ticks_to_ns(12_345, 100), 12_345 * 1_000_000_000 / 100);
    }

    #[test]
    fn ticks_to_ns_does_not_overflow() {
        // 256 cores * 1 year at 100 Hz = ~8e11 ticks; ticks * 1e9 would overflow u64.
        let ticks: u64 = 256 * 365 * 24 * 3600 * 100;
        assert!(ticks.checked_mul(1_000_000_000).is_none());
        assert_eq!(ticks_to_ns(ticks, 100), ticks * 10_000_000);
        // saturates rather than wrapping when even the result doesn't fit
        assert_eq!(ticks_to_ns(u64::MAX, 1), u64::MAX);
        // a zero tick rate can't divide by zero
        assert_eq!(ticks_to_ns(42, 0), 0);
    }

    // --- items 2 & 3: elapsed-based CPU% and first-sample handling ---

    #[test]
    fn elapsed_ns_uses_measured_time_with_fallback() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_millis(1500);
        assert_eq!(elapsed_ns_since(Some(t0), t1, 1_000_000_000), 1_500_000_000);
        assert_eq!(elapsed_ns_since(None, t1, 1_000_000_000), 1_000_000_000);
        // no measurable time passed -> fallback, never a division by zero
        assert_eq!(elapsed_ns_since(Some(t1), t1, 7), 7);
    }

    #[test]
    fn cpu_percent_divides_by_real_elapsed_time() {
        let mut stats = PidStats::default();
        let t0 = Instant::now();
        let interval = 1_000_000_000; // configured 1 s poll
        // first sample: no baseline -> no percentage, avg/max untouched
        let (delta, pct) = update_pid_cpu(&mut stats, None, 5_000_000_000, 42, t0, interval, 1);
        assert_eq!((delta, pct), (0, None));
        assert_eq!(stats.sample_count, 0);
        assert_eq!(stats.avg_cpu_percent, 0.0);
        assert_eq!(stats.max_cpu_percent, 0.0);

        // second sample 2 s later (poll overran), 1 s of CPU -> 50%, not 100%
        let t1 = t0 + Duration::from_secs(2);
        let (delta, pct) = update_pid_cpu(
            &mut stats,
            Some(5_000_000_000),
            6_000_000_000,
            42,
            t1,
            interval,
            2,
        );
        assert_eq!(delta, 1_000_000_000);
        assert_eq!(pct, Some(50.0));
        assert_eq!(stats.sample_count, 1);
        assert_eq!(stats.avg_cpu_percent, 50.0);
        assert_eq!(stats.max_cpu_percent, 50.0);
        assert_eq!(stats.last_seen, 2);
    }

    #[test]
    fn cpu_incremental_mean_is_exact_over_many_samples() {
        let mut stats = PidStats::default();
        let t0 = Instant::now();
        let mut cpu = 0u64;
        update_pid_cpu(&mut stats, None, cpu, 1, t0, 1, 0);
        // alternate 0% and 100% for a long time; the mean must stay at 50%
        for i in 1..=200_000u64 {
            let prev = cpu;
            if i % 2 == 0 {
                cpu += 1_000_000_000;
            }
            let t = t0 + Duration::from_secs(i);
            update_pid_cpu(&mut stats, Some(prev), cpu, 1, t, 1, i);
        }
        assert_eq!(stats.sample_count, 200_000);
        assert!((stats.avg_cpu_percent - 50.0).abs() < 1e-9);
        assert_eq!(stats.max_cpu_percent, 100.0);
    }

    #[test]
    fn build_found_entry_first_sample_has_no_baseline() {
        use procfs::process::Process;
        let pid = std::process::id();
        let stat = Process::new(pid as i32).unwrap().stat().unwrap();
        let mut last = HashMap::new();
        let mut stats = HashMap::new();
        let tps = procfs::ticks_per_second();

        let e1 = build_found_entry(pid, stat.clone(), None, None, tps, 1, &mut last, &mut stats);
        assert!(!e1.has_baseline);
        assert_eq!(e1.cpu_percent, 0.0);
        assert_eq!(
            stats[&pid].sample_count, 0,
            "first sample not folded into avg"
        );

        let e2 = build_found_entry(pid, stat, None, None, tps, 1, &mut last, &mut stats);
        assert!(e2.has_baseline);
        assert_eq!(stats[&pid].sample_count, 1);
    }

    // --- item 7: pid reuse resets history ---

    #[test]
    fn cpu_pid_reuse_resets_history() {
        let mut stats = PidStats::default();
        let t0 = Instant::now();
        update_pid_cpu(&mut stats, None, 0, 100, t0, 1, 1);
        update_pid_cpu(
            &mut stats,
            Some(0),
            1_000_000_000,
            100,
            t0 + Duration::from_secs(1),
            1,
            2,
        );
        assert_eq!(stats.max_cpu_percent, 100.0);

        // same pid, different starttime: the old baseline must not be used
        let (delta, pct) = update_pid_cpu(
            &mut stats,
            Some(1_000_000_000),
            50_000_000_000,
            999,
            t0 + Duration::from_secs(2),
            1,
            3,
        );
        assert_eq!((delta, pct), (0, None));
        assert_eq!(stats.max_cpu_percent, 0.0);
        assert_eq!(stats.sample_count, 0);
        assert_eq!(stats.starttime, Some(999));
    }

    #[test]
    fn proc_key_distinguishes_starttime() {
        let a = ProcKey::new(10, 1);
        let b = ProcKey::new(10, 2);
        assert_ne!(a, b);
        let set: HashSet<ProcKey> = [a, b, a].into_iter().collect();
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn bounds_pid_reuse_resets_net_wait() {
        let mut map: HashMap<u32, NetWaitStat> = HashMap::new();
        map.insert(
            7,
            NetWaitStat {
                count: 3,
                total_ns: 3_000_000,
                ..Default::default()
            },
        );
        // first poll pins the entry to starttime 50
        assert_eq!(net_wait_for(&mut map, ProcKey::new(7, 50), 1), (3, 3));
        // pid 7 reused by a process started at 60: totals reset
        assert_eq!(net_wait_for(&mut map, ProcKey::new(7, 60), 2), (0, 0));
        assert_eq!(map[&7].starttime, Some(60));
        // and pruning against a live set where pid 7 has yet another starttime drops it
        let scan = BoundsScan {
            listed: HashSet::from([7]),
            starttimes: HashMap::from([(7u32, 70u64)]),
        };
        prune_net_wait(&mut map, &scan, &HashSet::from([7]));
        assert!(map.is_empty());
    }

    #[test]
    fn network_identity_detects_reuse() {
        let mut identity = HashMap::new();
        assert_eq!(
            check_net_identity(&mut identity, ProcKey::new(5, 1), 1),
            NetIdentityCheck::Same
        );
        assert_eq!(
            check_net_identity(&mut identity, ProcKey::new(5, 1), 2),
            NetIdentityCheck::Same
        );
        assert_eq!(
            check_net_identity(&mut identity, ProcKey::new(5, 2), 3),
            NetIdentityCheck::Reused
        );
        // re-pinned to the new process
        assert_eq!(
            check_net_identity(&mut identity, ProcKey::new(5, 2), 4),
            NetIdentityCheck::Same
        );
    }

    // --- item 10: major faults compare per-interval deltas ---

    #[test]
    fn fault_deltas_are_per_interval() {
        assert_eq!(fault_deltas(None, 10, 4), (10, 4));
        assert_eq!(fault_deltas(Some((10, 4)), 15, 4), (5, 0));
        // counters going backwards never underflow
        assert_eq!(fault_deltas(Some((10, 4)), 3, 1), (0, 0));
    }

    #[test]
    fn fault_state_stops_realerting_on_cumulative_count() {
        let mut state = FaultMonitorState::default();
        let k = ProcKey::new(1, 1);
        state.begin_poll(Some(100));
        // first poll: lifetime counts are only a baseline
        assert_eq!(state.observe(k, 500, 0, 1), (0, 0));
        state.begin_poll(Some(200));
        assert_eq!(state.observe(k, 500, 0, 2), (0, 0)); // no new faults: no re-alert
        state.begin_poll(Some(300));
        assert_eq!(state.observe(k, 650, 0, 3), (150, 0));
        // a reused pid that started since the previous poll counts from process start
        state.begin_poll(Some(400));
        assert_eq!(state.observe(ProcKey::new(1, 350), 20, 0, 4), (20, 0));
    }

    // --- item 5: unique inodes from fdinfo ---

    #[test]
    fn parse_fdinfo_ino_reads_ino_field() {
        let fdinfo = "pos:\t0\nflags:\t0100002\nmnt_id:\t25\nino:\t123456\n";
        assert_eq!(parse_fdinfo_ino(fdinfo), Some(123456));
        assert_eq!(parse_fdinfo_ino("pos:\t0\nflags:\t02\n"), None);
        assert_eq!(parse_fdinfo_ino("ino:\tnot-a-number\n"), None);
        // the real file for one of our own fds parses
        let info = std::fs::read_to_string("/proc/self/fdinfo/0").unwrap_or_default();
        if info.contains("ino:") {
            assert!(parse_fdinfo_ino(&info).is_some());
        }
    }

    #[test]
    fn fdinfo_inode_identity_includes_mount_id() {
        let on_mnt25 = "pos:\t0\nflags:\t0100002\nmnt_id:\t25\nino:\t123456\n";
        let on_mnt31 = "pos:\t0\nflags:\t0100002\nmnt_id:\t31\nino:\t123456\n";
        let first = FdinfoInode::from_fdinfo(on_mnt25).unwrap();
        let other_mount = FdinfoInode::from_fdinfo(on_mnt31).unwrap();
        assert_eq!(first.ino, other_mount.ino);
        assert_ne!(
            first, other_mount,
            "inode numbers are only unique within a filesystem"
        );
        let unique: std::collections::HashSet<_> = [first, other_mount].into_iter().collect();
        assert_eq!(unique.len(), 2);
        let same_file = FdinfoInode::from_fdinfo(on_mnt25).unwrap();
        let unique: std::collections::HashSet<_> = [first, same_file].into_iter().collect();
        assert_eq!(unique.len(), 1, "multiple fds to one file count once");
        assert_eq!(
            FdinfoInode::from_fdinfo("pos:\t0\nflags:\t02\n"),
            None,
            "no ino: line means the kernel doesn't provide inode counts"
        );
        assert_eq!(
            FdinfoInode::from_fdinfo("pos:\t0\nflags:\t02\nino:\t123456\n"),
            Some(FdinfoInode {
                mnt_id: None,
                ino: 123456
            }),
            "without mnt_id, inode identity falls back to the inode number"
        );
    }

    #[test]
    fn parse_fdinfo_ino_distinguishes_targets_not_links() {
        use std::os::unix::fs::MetadataExt;
        let file = tempfile::NamedTempFile::new().unwrap();
        let f2 = std::fs::File::open(file.path()).unwrap();
        let target_ino = std::fs::metadata(file.path()).unwrap().ino();
        use std::os::fd::AsRawFd;
        let info =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f2.as_raw_fd())).unwrap();
        assert_eq!(parse_fdinfo_ino(&info), Some(target_ino));
    }

    // --- item 9: per-namespace socket tables ---

    #[test]
    fn parse_netns_link_and_owned_socket_matching() {
        use network_interface::{Addr, NetworkInterface, V4IfAddr};
        use std::net::{IpAddr, Ipv4Addr};

        assert_eq!(parse_netns_link("net:[4026531840]"), Some(4026531840));
        assert_eq!(parse_netns_link("mnt:[1]"), None);
        assert_eq!(parse_netns_link("net:[x]"), None);

        let eth0 = NetworkInterface {
            name: "eth0".into(),
            addr: vec![Addr::V4(V4IfAddr {
                ip: Ipv4Addr::new(10, 0, 0, 5),
                broadcast: None,
                netmask: None,
            })],
            mac_addr: None,
            index: 2,
            internal: false,
        };
        let table: SocketTable = HashMap::from([
            (1, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            (2, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            (3, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
        ]);
        let ifaces = std::slice::from_ref(&eth0);
        assert_eq!(
            match_owned_sockets(&[1, 2], &table, ifaces),
            Some(("eth0".into(), "10.0.0.5".into()))
        );
        // loopback and unknown-interface sockets don't match; unowned inodes are ignored
        assert_eq!(match_owned_sockets(&[1, 3], &table, ifaces), None);
        assert_eq!(match_owned_sockets(&[99], &table, ifaces), None);

        let mut tables = NetnsTables::default();
        assert!(tables.is_empty());
        tables.insert(4026531840, table);
        assert_eq!(tables.len(), 1);
    }

    // --- item 6: GPU dedupe (averaged per interval) ---

    #[test]
    fn gpu_processes_are_deduped_by_pid() {
        let p = |pid, gpu, memory, encoder, decoder| GpuProcessSample {
            pid,
            sm: gpu,
            memory,
            encoder,
            decoder,
        };
        let out = dedupe_gpu_processes(vec![
            p(10, 5, 1, 0, 0),
            p(20, 1, 1, 1, 1),
            p(10, 3, 9, 2, 0),
        ]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].pid, 10);
        // each field is the average of the pid's samples, rounded down
        assert_eq!(
            (out[0].sm, out[0].memory, out[0].encoder, out[0].decoder),
            (4, 5, 1, 0)
        );
        assert_eq!(out[1].pid, 20);
    }

    // --- lifecycle: hard cap ---

    #[test]
    fn tracking_cap_bounds() {
        assert_eq!(tracking_cap_for(None), DEFAULT_TRACKING_CAP);
        assert_eq!(tracking_cap_for(Some(32_768)), 65_536);
        assert_eq!(tracking_cap_for(Some(100_000)), 200_000);
        assert_eq!(tracking_cap_for(Some(4_194_304)), MAX_TRACKING_CAP);
        assert_eq!(tracking_cap_for(Some(1)), DEFAULT_TRACKING_CAP);
        let cap = tracking_cap();
        assert!((DEFAULT_TRACKING_CAP..=MAX_TRACKING_CAP).contains(&cap));
    }

    #[test]
    fn enforce_cap_evicts_oldest_first() {
        let mut map: HashMap<u32, u64> = (0..100u32).map(|k| (k, k as u64)).collect();
        assert_eq!(enforce_cap(&mut map, 100, |_, v| *v), 0, "at cap: no-op");
        map.insert(100, 100);
        let evicted = enforce_cap(&mut map, 100, |_, v| *v);
        assert_eq!(evicted, 11); // down to 90% of the cap
        assert_eq!(map.len(), 90);
        assert!((0..11).all(|k| !map.contains_key(&k)), "oldest evicted");
        assert!((11..=100).all(|k| map.contains_key(&k)), "newest kept");
    }

    // --- lifecycle: cpu ---

    fn cpu_maps(n: u32) -> (HashMap<u32, u64>, HashMap<u32, PidStats>) {
        let last = (0..n).map(|p| (p, 0)).collect();
        let stats = (0..n)
            .map(|p| {
                (
                    p,
                    PidStats {
                        last_seen: p as u64,
                        ..Default::default()
                    },
                )
            })
            .collect();
        (last, stats)
    }

    #[test]
    fn cpu_finish_scan_prunes_dead_only_on_success() {
        let (mut last, mut stats) = cpu_maps(3);
        // failed scan: nothing pruned
        finish_cpu_scan(&mut last, &mut stats, None, 1000);
        assert_eq!((last.len(), stats.len()), (3, 3));
        // successful scan: dead pid 1 pruned
        let live = HashSet::from([0, 2]);
        finish_cpu_scan(&mut last, &mut stats, Some(&live), 1000);
        assert_eq!(stats.keys().copied().collect::<HashSet<_>>(), live);
        assert_eq!(last.keys().copied().collect::<HashSet<_>>(), live);
    }

    #[test]
    fn cpu_cap_holds() {
        let (mut last, mut stats) = cpu_maps(1000);
        // all "live", but over the cap: oldest-seen evicted from both maps
        let live: HashSet<u32> = (0..1000).collect();
        finish_cpu_scan(&mut last, &mut stats, Some(&live), 100);
        assert!(stats.len() <= 100);
        assert_eq!(last.len(), stats.len());
        assert!(stats.contains_key(&999) && !stats.contains_key(&0));
    }

    // --- lifecycle: major faults ---

    #[test]
    fn fault_state_prunes_only_on_success_and_caps() {
        let mut state = FaultMonitorState::default();
        for pid in 0..10u32 {
            state.observe(ProcKey::new(pid, 1), 0, 0, pid as u64);
        }
        state.finish_scan(None, 1000);
        assert_eq!(state.prev.len(), 10, "failed scan must not prune");

        let live: HashSet<ProcKey> = (0..5u32).map(|p| ProcKey::new(p, 1)).collect();
        state.finish_scan(Some(&live), 1000);
        assert_eq!(state.prev.keys().copied().collect::<HashSet<_>>(), live);

        // a reused pid (new starttime) is a different key: the old entry is pruned
        let reused: HashSet<ProcKey> = HashSet::from([ProcKey::new(0, 2)]);
        state.observe(ProcKey::new(0, 2), 0, 0, 20);
        state.finish_scan(Some(&reused), 1000);
        assert_eq!(state.prev.len(), 1);
        assert!(state.prev.contains_key(&ProcKey::new(0, 2)));

        for pid in 0..500u32 {
            state.observe(ProcKey::new(pid, 9), 0, 0, 100 + pid as u64);
        }
        state.finish_scan(None, 50);
        assert!(state.prev.len() <= 50);
        assert!(state.prev.contains_key(&ProcKey::new(499, 9)));
    }

    // --- lifecycle: bounds net-wait ---

    #[test]
    fn bounds_finish_scan_prunes_only_on_success_and_caps() {
        let net_wait: SharedNetWaitMap = Arc::new(Mutex::new(HashMap::new()));
        for pid in 0..10 {
            apply_net_wait_events(&net_wait, &[NetWaitEvent::new(pid, 1)]);
        }
        let mut map = net_wait.lock().unwrap();
        let existed: HashSet<u32> = map.keys().copied().collect();
        finish_bounds_scan(&mut map, None, &existed, 1000);
        assert_eq!(map.len(), 10, "failed scan must not prune");

        let scan = BoundsScan {
            listed: (0..4).collect(),
            starttimes: (0..4).map(|p| (p, 1)).collect(),
        };
        finish_bounds_scan(&mut map, Some(&scan), &existed, 1000);
        assert_eq!(map.len(), 4);

        for pid in 100..400u32 {
            map.insert(
                pid,
                NetWaitStat {
                    last_seen: pid as u64 + 1_000_000,
                    ..Default::default()
                },
            );
        }
        finish_bounds_scan(&mut map, None, &HashSet::new(), 50);
        assert!(map.len() <= 50);
        assert!(map.contains_key(&399));
    }

    // --- lifecycle: network stats ---

    #[test]
    fn network_cap_holds_and_prune_removes_dead() {
        let net_stats: SharedNetStats = Arc::new(Mutex::new(HashMap::new()));
        for pid in 0..300 {
            apply_socket_stats_event(&net_stats, &SocketStatsEvent::new(pid));
        }
        enforce_net_stats_cap(&net_stats, 100);
        assert!(net_stats.lock().unwrap().len() <= 100);

        let survivors: Vec<u32> = net_stats.lock().unwrap().keys().copied().collect();
        prune_dead_pids(&net_stats, survivors[..10].to_vec());
        assert_eq!(net_stats.lock().unwrap().len(), survivors.len() - 10);
    }

    #[test]
    fn network_byte_counters_saturate() {
        let net_stats: SharedNetStats =
            Arc::new(Mutex::new(HashMap::from([(1, NetStats::default())])));
        net_stats.lock().unwrap().get_mut(&1).unwrap().bytes_sent = u64::MAX - 1;
        let mut e = SocketStatsEvent::new(1);
        e.bytes_sent_delta = 10;
        apply_socket_stats_event(&net_stats, &e);
        assert_eq!(net_stats.lock().unwrap()[&1].bytes_sent, u64::MAX);
    }
}

// =====================================================================================
// Output/config review fixes: queued remote output for monitors, HTTP circuit breaker,
// TCP syslog timeouts, log file permissions, report starvation, control-character
// escaping, URL redaction, syslog startup warnings, empty lists, and the
// config/blocking/drop-report/cache boundaries.
// =====================================================================================
#[cfg(test)]
mod output_review_tests {
    use std::{
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use panhandle_common::*;

    use crate::{helpers::*, input_configs::*};

    // ---- control characters in plain-text output ----

    #[test]
    fn test_escape_control_chars() {
        assert!(matches!(
            escape_control_chars("plain text"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(escape_control_chars("a\nb\rc\td"), "a\\nb\\rc\\td");
        assert_eq!(escape_control_chars("x\x1b[31my\x7f"), "x\\x1b[31my\\x7f");
        assert_eq!(escape_control_chars("ü\u{0}"), "ü\\x00");
    }

    #[test]
    fn test_plain_events_cannot_forge_lines() {
        let mut event = ExecveEvent::new_for_test();
        event.uid = u32::MAX;
        event.filename[..7].copy_from_slice(b"/bin/sh");
        event.command[..2].copy_from_slice(b"sh");
        let forged = b"x\napplication: panhandle, hostname: fake";
        event.argv[0][..forged.len()].copy_from_slice(forged);
        event.envp[0][..5].copy_from_slice(b"A=\r\nB");
        let plain = render_execve_event(&event, &[], "node1", false, "ts").unwrap();
        assert!(!plain.contains('\n') && !plain.contains('\r'), "{plain}");
        assert!(plain.contains("x\\napplication: panhandle"), "{plain}");
        assert!(plain.contains("A=\\r\\nB"), "{plain}");
        // JSON is escaped by serde and keeps the raw value
        let json = render_execve_event(&event, &[], "node1", true, "ts").unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["args"][0],
            "x\napplication: panhandle, hostname: fake"
        );

        let mut shell = Readline::new_for_test();
        shell.uid = u32::MAX;
        shell.command[..4].copy_from_slice(b"bash");
        shell.entry[..9].copy_from_slice(b"ls\nfake:1");
        let plain = render_shell_event(&shell, "node1", false, "ts");
        assert!(plain.contains("entry: ls\\nfake:1,"), "{plain}");
        assert!(!plain.contains('\n'));
    }

    // ---- --executables doesn't apply to shell events ----

    #[test]
    fn test_shell_events_are_not_filtered_by_executables() {
        // render_shell_event has no filter parameter any more: a bash/zsh line (whose
        // command is the 16-byte comm, never an absolute path) is always rendered
        let mut shell = Readline::new_for_test();
        shell.uid = u32::MAX;
        shell.command[..4].copy_from_slice(b"bash");
        shell.entry[..2].copy_from_slice(b"id");
        let json = render_shell_event(&shell, "node1", true, "ts");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["entry"], "id");
        // execve events still are filtered
        let mut event = ExecveEvent::new_for_test();
        event.filename[..7].copy_from_slice(b"/bin/ls");
        let filter = vec!["/usr/bin/ssh".to_string()];
        assert!(render_execve_event(&event, &filter, "node1", true, "ts").is_none());
    }

    // ---- log file permissions ----

    #[test]
    fn test_open_log_file_restricts_existing_group_readable_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panhandle.log");
        std::fs::write(&path, "old line\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let (_file, old_mode) = open_log_file(&path).unwrap();
        assert_eq!(old_mode, Some(0o644));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        // existing content is kept (append)
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old line\n");

        // already 0600: left alone, nothing to report
        let (_file, old_mode) = open_log_file(&path).unwrap();
        assert_eq!(old_mode, None);
    }

    #[test]
    fn test_open_log_file_new_file_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.log");
        let (_file, old_mode) = open_log_file(&path).unwrap();
        assert_eq!(old_mode, None);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "new log file is owner-only, got {mode:o}");

        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            open_log_file(&link).is_err(),
            "O_NOFOLLOW refuses a symlink"
        );
    }

    // ---- output worker ----

    /// Records every delivered message; each delivery takes `delay` and returns `ok`.
    #[derive(Clone)]
    struct RecordingDelivery {
        seen: Arc<Mutex<Vec<String>>>,
        delay: Duration,
        ok: bool,
    }

    impl RecordingDelivery {
        fn new(delay: Duration, ok: bool) -> Self {
            Self {
                seen: Arc::new(Mutex::new(Vec::new())),
                delay,
                ok,
            }
        }
    }

    impl OutputDelivery for RecordingDelivery {
        async fn deliver(&mut self, message: &str) -> bool {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.seen.lock().unwrap().push(message.to_string());
            self.ok
        }
    }

    /// Never finishes a delivery.
    struct StalledDelivery;

    impl OutputDelivery for StalledDelivery {
        async fn deliver(&mut self, _message: &str) -> bool {
            std::future::pending::<()>().await;
            true
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_dropped_report_is_not_starved_by_a_busy_queue() {
        // a destination slower than the producers: the queue never empties
        let delivery = RecordingDelivery::new(Duration::from_secs(1), true);
        let seen = delivery.seen.clone();
        let (queue, worker) = spawn_output_worker_with(
            delivery,
            Arc::new("node1".to_string()),
            false,
            4,
            Duration::from_secs(1),
        );
        let producer = tokio::spawn(async move {
            loop {
                queue.push("event".to_string());
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });
        tokio::time::sleep(DROPPED_REPORT_INTERVAL * 3).await;
        producer.abort();
        let reports = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.contains("events dropped"))
            .count();
        assert!(reports >= 2, "dropped-message reports were starved");
        worker.request_shutdown();
        let _ = worker.join.await;
    }

    #[tokio::test]
    async fn test_output_queue_capacity_boundary_with_stalled_sink() {
        let (queue, worker) = spawn_output_worker_with(
            StalledDelivery,
            Arc::new("node1".to_string()),
            false,
            OUTPUT_QUEUE_CAPACITY,
            Duration::from_secs(1),
        );
        // the current-thread test runtime doesn't run the worker until this test yields
        for i in 0..OUTPUT_QUEUE_CAPACITY {
            assert!(queue.push(format!("m{i}")), "message {i} should fit");
        }
        assert_eq!(queue.dropped(), 0);
        assert_eq!(queue.queued(), OUTPUT_QUEUE_CAPACITY);
        assert!(!queue.push("one too many".to_string()));
        assert_eq!(queue.dropped(), 1);
        worker.join.abort();
    }

    #[tokio::test]
    async fn test_output_queue_byte_cap() {
        let (queue, worker) = spawn_output_worker_with(
            StalledDelivery,
            Arc::new("node1".to_string()),
            false,
            OUTPUT_QUEUE_CAPACITY,
            Duration::from_secs(1),
        );
        let big = "x".repeat(OUTPUT_QUEUE_MAX_BYTES / 2);
        assert!(queue.push(big.clone()));
        assert!(queue.push(big.clone()));
        assert!(!queue.push("y".to_string()), "byte cap reached");
        assert_eq!(queue.dropped(), 1);
        worker.join.abort();
    }

    #[tokio::test]
    async fn test_skipped_deliveries_count_as_dropped() {
        let delivery = RecordingDelivery::new(Duration::ZERO, false);
        let seen = delivery.seen.clone();
        let (queue, worker) = spawn_output_worker_with(
            delivery,
            Arc::new("node1".to_string()),
            false,
            16,
            Duration::from_secs(5),
        );
        for i in 0..3 {
            assert!(queue.push(format!("m{i}")));
        }
        worker.request_shutdown();
        worker.join.await.unwrap();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(&seen[..3], ["m0", "m1", "m2"]);
        assert!(seen[3].contains("3 events dropped"), "{seen:?}");
    }

    #[tokio::test]
    async fn test_push_after_worker_stopped_is_counted() {
        let (queue, worker) = spawn_output_worker_with(
            RecordingDelivery::new(Duration::ZERO, true),
            Arc::new("node1".to_string()),
            false,
            4,
            Duration::from_secs(1),
        );
        worker.request_shutdown();
        worker.join.await.unwrap();
        assert!(!queue.push("late".to_string()));
        assert!(!queue.push("later".to_string()));
        assert_eq!(queue.dropped(), 2);
    }

    #[tokio::test]
    async fn test_shutdown_deadline_bounds_the_flush() {
        let (queue, worker) = spawn_output_worker_with(
            StalledDelivery,
            Arc::new("node1".to_string()),
            false,
            4,
            Duration::from_secs(60),
        );
        queue.push("stuck".to_string());
        let start = tokio::time::Instant::now();
        worker.request_shutdown_by(start + Duration::from_millis(200));
        tokio::time::timeout(Duration::from_secs(5), worker.join)
            .await
            .expect("flush stops at the requested deadline")
            .unwrap();
    }

    // ---- HTTP circuit breaker ----

    #[test]
    fn test_http_circuit_opens_after_threshold_and_backs_off() {
        let mut circuit = HttpCircuit::default();
        let t0 = tokio::time::Instant::now();
        for _ in 0..HTTP_CIRCUIT_FAILURE_THRESHOLD - 1 {
            circuit.record(false, t0);
            assert!(circuit.allows(t0), "still closed below the threshold");
        }
        circuit.record(false, t0);
        assert!(!circuit.allows(t0));
        assert_eq!(circuit.retry_at(), Some(t0 + HTTP_CIRCUIT_BACKOFF_MIN));
        assert!(circuit.allows(t0 + HTTP_CIRCUIT_BACKOFF_MIN));

        // each failed probe doubles the wait, up to the maximum
        let mut expected = HTTP_CIRCUIT_BACKOFF_MIN;
        let mut now = t0;
        for _ in 0..10 {
            now = circuit.retry_at().unwrap();
            circuit.record(false, now);
            expected = (expected * 2).min(HTTP_CIRCUIT_BACKOFF_MAX);
            assert_eq!(circuit.retry_at(), Some(now + expected));
        }
        assert_eq!(expected, HTTP_CIRCUIT_BACKOFF_MAX);

        // one success closes it again
        circuit.record(true, now);
        assert!(circuit.allows(now));
        assert_eq!(circuit.retry_at(), None);
    }

    fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn sinks(url: String) -> OutputSinks {
        OutputSinks {
            client: Some(reqwest::Client::new()),
            http: true,
            url: Arc::new(url),
            syslog: false,
            syslog_address: Arc::new(String::new()),
            hostname: Arc::new("node1".to_string()),
            json: false,
            debug: false,
        }
    }

    #[tokio::test]
    async fn test_remote_delivery_skips_down_endpoint() {
        let mut delivery =
            RemoteDelivery::new(sinks(format!("http://127.0.0.1:{}/", closed_port())));
        for _ in 0..HTTP_CIRCUIT_FAILURE_THRESHOLD {
            assert!(
                !delivery.deliver("m").await,
                "a failed send is not delivered (counted as a drop)"
            );
        }
        let start = Instant::now();
        assert!(
            !delivery.deliver("m").await,
            "skipped while the endpoint is down"
        );
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn test_http_connect_refused_is_retried_then_reported() {
        let client = reqwest::Client::new();
        let url = format!("http://127.0.0.1:{}/", closed_port());
        let start = Instant::now();
        let err = send_http_post(&client, &url, "m", &false, &false)
            .await
            .unwrap_err();
        assert!(err.is_connect());
        assert!(http_error_is_retryable(&err));
        // HTTP_MAX_RETRIES + 1 attempts means HTTP_MAX_RETRIES doubling backoffs
        let mut waited = Duration::ZERO;
        let mut backoff = HTTP_RETRY_BACKOFF;
        for _ in 0..HTTP_MAX_RETRIES {
            waited += backoff;
            backoff *= 2;
        }
        assert!(
            start.elapsed() >= waited,
            "{:?} < {:?}",
            start.elapsed(),
            waited
        );
        assert!(start.elapsed() < waited + backoff, "no extra attempt");
    }

    #[tokio::test]
    async fn test_http_error_display_hides_url_credentials() {
        let client = reqwest::Client::new();
        let url = format!(
            "http://user:s3cret@127.0.0.1:{}/ingest?token=abc123",
            closed_port()
        );
        let err = send_http_post(&client, &url, "m", &false, &false)
            .await
            .unwrap_err();
        let shown = err.to_string();
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(!shown.contains("abc123"), "{shown}");
    }

    #[test]
    fn test_error_log_limiter_rate_limits() {
        let limiter = ErrorLogLimiter::new("TEST");
        assert!(limiter.log(&"first"));
        assert!(!limiter.log(&"second"));
        assert!(!limiter.log(&"third"));
    }

    // ---- URL redaction and validation ----

    #[test]
    fn test_redact_url_masks_query_values() {
        assert_eq!(
            redact_url_credentials("https://example.com/in?token=abc&key=k1"),
            "https://example.com/in?token=***&key=***"
        );
        assert_eq!(
            redact_url_credentials("https://u:p@example.com/in?apikey=z#frag"),
            "https://***@example.com/in?apikey=***#frag"
        );
        assert_eq!(
            redact_url_credentials("https://example.com/plain"),
            "https://example.com/plain"
        );
        let unparsable = redact_url_credentials("weird://us er:p@ss@host/x?password=hunter2");
        assert!(!unparsable.contains("hunter2"), "{unparsable}");
        assert!(!unparsable.contains("p@ss"), "{unparsable}");
    }

    #[tokio::test]
    async fn test_validate_url_schemes_and_redaction() {
        assert!(validate_url("http://example.com/x").await.is_ok());
        assert!(validate_url("https://example.com").await.is_ok());
        for bad in ["ftp://example.com", "file:///etc/passwd", "unix:/run/x"] {
            let err = validate_url(bad).await.unwrap_err();
            assert!(err.contains("only http:// and https://"), "{bad}: {err}");
        }
        let err = validate_url("ftp://user:hunter2@example.com/?secret=s")
            .await
            .unwrap_err();
        assert!(
            !err.contains("hunter2") && !err.contains("secret=s"),
            "{err}"
        );
    }

    #[test]
    fn test_redact_args_for_display_hides_url_credentials() {
        let args = RawArgs {
            output: Some(OutputCommand::Output {
                file: None,
                http: Some("https://user:hunter2@example.com/x?token=t0k".to_string()),
                syslog: None,
            }),
            ..Default::default()
        };
        let shown = format!("{:?}", crate::redact_args_for_display(&args));
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(!shown.contains("t0k"), "{shown}");
        // the original is untouched
        assert!(format!("{args:?}").contains("hunter2"));
    }

    // ---- syslog ----

    #[tokio::test]
    async fn test_syslog_startup_warning() {
        assert_eq!(syslog_startup_warning("unix").await, None);
        assert_eq!(syslog_startup_warning("/dev/log").await, None);
        // UDP only needs to resolve
        assert_eq!(syslog_startup_warning("localhost:9/udp").await, None);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            syslog_startup_warning(&format!("127.0.0.1:{port}/tcp")).await,
            None
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_syslog_tcp_write_to_stalled_server_times_out() {
        // a server that accepts but never reads: writes must eventually fail (bounded
        // by SYSLOG_TCP_TIMEOUT) instead of blocking forever
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("127.0.0.1:{}/tcp", listener.local_addr().unwrap().port());
        let held = Arc::new(Mutex::new(Vec::new()));
        let held_accept = held.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                held_accept.lock().unwrap().push(stream);
            }
        });
        // once the socket buffers fill, a send hits the write timeout (and then retries
        // once on a fresh connection); every send must still return in bounded time
        let message = "x".repeat(64 * 1024);
        let mut hit_timeout = false;
        for _ in 0..4000 {
            let start = Instant::now();
            let _ = send_syslog("host", &message, &address, &false, &false).await;
            let took = start.elapsed();
            assert!(took < SYSLOG_TCP_TIMEOUT * 3, "one send took {took:?}");
            if took >= SYSLOG_TCP_TIMEOUT {
                hit_timeout = true;
                break;
            }
        }
        assert!(
            hit_timeout,
            "writes to a server that never reads never stalled"
        );
    }

    // ---- blocking helpers and username lookups off the async threads ----

    #[test]
    fn test_run_blocking_outside_runtime() {
        assert_eq!(run_blocking(|| 7), 7);
    }

    #[tokio::test]
    async fn test_run_blocking_current_thread_runtime() {
        assert_eq!(run_blocking(|| 8), 8);
        // resolve_username must not panic on a current-thread runtime either
        assert_eq!(resolve_username(u32::MAX), "unknown");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_run_blocking_multi_thread_runtime() {
        assert_eq!(run_blocking(|| 9), 9);
        assert_eq!(resolve_username(0), "root");
    }

    // ---- empty lists ----

    #[test]
    fn test_normalize_empty_lists() {
        let mut args = RawArgs {
            syscalls: Some(vec![]),
            pid_list: Some(vec![]),
            executables: Some(vec![]),
            comm_allow: Some(vec![]),
            comm_deny: Some(vec![]),
            block_paths: Some(vec![]),
            ..Default::default()
        };
        let cleared = normalize_empty_lists(&mut args);
        assert_eq!(
            cleared,
            [
                "syscalls",
                "pid_list",
                "executables",
                "comm_allow",
                "comm_deny",
                "block_paths"
            ]
        );
        assert_eq!(args, RawArgs::default());
        // syscalls: [] no longer disables the default execve monitor
        assert!(should_run_default_execve_monitor(
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            args.syscalls.is_some()
        ));

        // non-empty lists (even with an empty entry, rejected later) are kept
        let mut args = RawArgs {
            syscalls: Some(vec!["open".to_string()]),
            comm_deny: Some(vec![String::new()]),
            pid_list: Some(vec![1]),
            ..Default::default()
        };
        assert!(normalize_empty_lists(&mut args).is_empty());
        assert_eq!(args.comm_deny, Some(vec![String::new()]));
        assert!(
            validate_no_empty_entries("--comm-deny", args.comm_deny.as_ref().unwrap()).is_err()
        );
    }

    #[test]
    fn test_empty_lists_from_config_file() {
        let config: ConfigArgs =
            yaml_serde::from_str("syscalls: []\ncomm_allow: []\npid_list: []\n").unwrap();
        let mut args: RawArgs = config.into();
        normalize_empty_lists(&mut args);
        assert_eq!(args.syscalls, None);
        assert_eq!(args.pid_list, None);
        assert!(validate_system_wide_allow(&args).is_ok());
        assert!(blocking_options_without_syscalls(&args).is_empty());
    }

    // ---- --allow-system-wide and blocking options ----

    fn strings(items: &[&str]) -> Option<Vec<String>> {
        Some(items.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn test_validate_system_wide_allow_table() {
        let base = RawArgs {
            syscalls: strings(&["execve"]),
            comm_allow: strings(&["bash"]),
            ..Default::default()
        };
        let err = validate_system_wide_allow(&base).unwrap_err();
        assert!(err.contains("pass --allow-system-wide to confirm"), "{err}");

        let with_cgroup = RawArgs {
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/job.slice")),
            ..base.clone()
        };
        assert!(validate_system_wide_allow(&with_cgroup).is_ok());

        let confirmed = RawArgs {
            allow_system_wide: true,
            ..base.clone()
        };
        assert!(validate_system_wide_allow(&confirmed).is_ok());

        let deny = RawArgs {
            syscalls: strings(&["execve"]),
            comm_deny: strings(&["nc"]),
            ..Default::default()
        };
        assert!(validate_system_wide_allow(&deny).is_ok());

        // an allow list without --syscalls has no effect, so it isn't refused here
        // (blocking_options_without_syscalls warns about it instead)
        let no_syscalls = RawArgs {
            syscalls: None,
            ..base.clone()
        };
        assert!(validate_system_wide_allow(&no_syscalls).is_ok());
        assert_eq!(
            blocking_options_without_syscalls(&no_syscalls),
            ["--comm-allow"]
        );
    }

    #[tokio::test]
    async fn test_allow_system_wide_merge_is_or() {
        for (cli, config) in [(false, false), (true, false), (false, true), (true, true)] {
            let cli_args = RawArgs {
                allow_system_wide: cli,
                ..Default::default()
            };
            let config_args = ConfigArgs {
                allow_system_wide: config,
                ..Default::default()
            };
            let merged = merge_args(cli_args, config_args).await;
            assert_eq!(merged.allow_system_wide, cli || config, "{cli} {config}");
        }
        let from_config: RawArgs = ConfigArgs {
            allow_system_wide: true,
            ..Default::default()
        }
        .into();
        assert!(from_config.allow_system_wide);
    }

    #[test]
    fn test_each_blocking_option_without_syscalls_warns() {
        let cases: [(RawArgs, &str); 3] = [
            (
                RawArgs {
                    allow_system_wide: true,
                    ..Default::default()
                },
                "--allow-system-wide",
            ),
            (
                RawArgs {
                    block_paths: strings(&["/etc/shadow"]),
                    ..Default::default()
                },
                "--block-paths",
            ),
            (
                RawArgs {
                    comm_allow: strings(&["bash"]),
                    ..Default::default()
                },
                "--comm-allow",
            ),
        ];
        for (args, option) in cases {
            assert_eq!(blocking_options_without_syscalls(&args), [option]);
        }
    }

    #[tokio::test]
    async fn test_cli_overrides_config_provenance() {
        let cli = RawArgs {
            block_paths: strings(&["/cli"]),
            comm_allow: strings(&["cli_allow"]),
            comm_deny: strings(&["cli_deny"]),
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/cli")),
            syscalls: strings(&["execve"]),
            output: Some(OutputCommand::Output {
                file: None,
                http: None,
                syslog: Some(Some("cli.example.com:514/tcp".to_string())),
            }),
            ..Default::default()
        };
        let config = ConfigArgs {
            block_paths: strings(&["/config"]),
            comm_allow: strings(&["cfg_allow"]),
            comm_deny: strings(&["cfg_deny"]),
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/config")),
            syscalls: strings(&["open"]),
            output: Some(vec![OutputConfig::Syslog {
                syslog: Some(Some("cfg.example.com:514/udp".to_string())),
            }]),
            ..Default::default()
        };
        let provenance = merge_provenance(&cli, &config);
        for field in [
            "block_paths",
            "comm_allow",
            "comm_deny",
            "cgroup",
            "syscalls",
        ] {
            assert!(
                provenance.contains(&format!("{field}=cli")),
                "{field}: {provenance:?}"
            );
        }
        let merged = merge_args(cli, config).await;
        assert_eq!(merged.block_paths, strings(&["/cli"]));
        assert_eq!(merged.comm_allow, strings(&["cli_allow"]));
        assert_eq!(merged.comm_deny, strings(&["cli_deny"]));
        assert_eq!(merged.cgroup, Some(PathBuf::from("/sys/fs/cgroup/cli")));
        assert_eq!(merged.syscalls, strings(&["execve"]));
        match merged.output {
            Some(OutputCommand::Output { syslog, .. }) => {
                assert_eq!(syslog, Some(Some("cli.example.com:514/tcp".to_string())))
            }
            None => panic!("output lost in merge"),
        }

        // config-only values are reported as such
        let config_only = ConfigArgs {
            cgroup: Some(PathBuf::from("/sys/fs/cgroup/config")),
            ..Default::default()
        };
        assert_eq!(
            merge_provenance(&RawArgs::default(), &config_only),
            ["cgroup=config"]
        );
    }

    // ---- kernel ring-buffer drop reports ----

    #[test]
    fn test_ring_drop_deltas() {
        let mut previous = [0u64; DROP_COUNTERS as usize];
        assert!(ring_drop_deltas(&mut previous, [0; DROP_COUNTERS as usize]).is_empty());

        let mut totals = [0u64; DROP_COUNTERS as usize];
        totals[0] = 3;
        totals[3] = 5;
        assert_eq!(
            ring_drop_deltas(&mut previous, totals),
            [(DROP_NAMES[0], 3), (DROP_NAMES[3], 5)]
        );
        // unchanged totals: nothing new
        assert!(ring_drop_deltas(&mut previous, totals).is_empty());

        // wraparound: u64::MAX -> 1 is 2 new drops
        let mut previous = [0u64; DROP_COUNTERS as usize];
        previous[1] = u64::MAX;
        let mut totals = previous;
        totals[1] = 1;
        assert_eq!(
            ring_drop_deltas(&mut previous, totals),
            [(DROP_NAMES[1], 2)]
        );

        // order follows DROP_NAMES whatever the size of each delta
        let mut previous = [0u64; DROP_COUNTERS as usize];
        let totals: [u64; DROP_COUNTERS as usize] =
            std::array::from_fn(|i| (DROP_COUNTERS as u64 - i as u64) * 10);
        let names: Vec<&str> = ring_drop_deltas(&mut previous, totals)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, DROP_NAMES);
    }

    #[test]
    fn test_ring_drops_report_formats() {
        let deltas = [("execve", 3u64), ("zsh zle", 1)];
        let json = ring_drops_report("node1", true, &deltas, "ts");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["ring_dropped"]["execve"], 3);
        assert_eq!(value["ring_dropped"]["zsh zle"], 1);
        assert!(
            value["warning"]
                .as_str()
                .unwrap()
                .contains("ring buffer full")
        );
        assert_eq!(value["hostname"], "node1");

        let text = ring_drops_report("node1", false, &deltas, "ts");
        assert!(text.contains("execve: 3"), "{text}");
        assert!(text.contains("zsh zle: 1"), "{text}");
    }

    // ---- username cache boundaries ----

    fn real_cache() -> UsernameCache {
        UsernameCache::new(
            USERNAME_CACHE_MAX_ENTRIES,
            USERNAME_CACHE_TTL,
            USERNAME_CACHE_NEGATIVE_TTL,
            USERNAME_CACHE_SWEEP_INTERVAL,
        )
    }

    #[test]
    fn test_username_cache_size_boundary() {
        let mut cache = real_cache();
        let start = Instant::now();
        let max = USERNAME_CACHE_MAX_ENTRIES as u32;
        for uid in 0..max {
            cache.insert(
                uid,
                Some(format!("u{uid}")),
                start + Duration::from_millis(uid as u64),
            );
        }
        assert_eq!(cache.len(), USERNAME_CACHE_MAX_ENTRIES);
        let now = start + Duration::from_secs(5);
        assert!(cache.get(0, now).is_some(), "all {max} entries fit");

        // re-inserting an existing UID while full evicts nothing
        cache.insert(5, Some("renamed".to_string()), now);
        assert_eq!(cache.len(), USERNAME_CACHE_MAX_ENTRIES);
        assert!(cache.get(0, now).is_some());
        assert_eq!(cache.get(5, now), Some(Some("renamed".to_string())));

        // one more UID evicts exactly the oldest entry
        cache.insert(max, None, now);
        assert_eq!(cache.len(), USERNAME_CACHE_MAX_ENTRIES);
        assert_eq!(cache.get(0, now), None);
        assert!(cache.get(1, now).is_some());
        assert_eq!(cache.get(max, now), Some(None));
    }

    #[test]
    fn test_username_cache_ttl_boundaries() {
        let mut cache = real_cache();
        let t0 = Instant::now();
        cache.insert(1, Some("alice".to_string()), t0);
        cache.insert(2, None, t0);
        let at = |secs| t0 + Duration::from_secs(secs);

        assert_eq!(USERNAME_CACHE_TTL, Duration::from_secs(300));
        assert_eq!(cache.get(1, at(299)), Some(Some("alice".to_string())));
        assert_eq!(cache.get(1, at(300)), None);

        assert_eq!(USERNAME_CACHE_NEGATIVE_TTL, Duration::from_secs(30));
        assert_eq!(cache.get(2, at(29)), Some(None));
        assert_eq!(cache.get(2, at(30)), None);
    }

    // ---- task supervision ----

    #[tokio::test]
    async fn test_first_finished_returns_first_finished_task() {
        let mut tasks: Vec<(&'static str, tokio::task::JoinHandle<()>)> = vec![
            ("slow", tokio::spawn(std::future::pending::<()>())),
            (
                "fast",
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }),
            ),
            (
                "slower",
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }),
            ),
        ];
        let (index, result) =
            tokio::time::timeout(Duration::from_secs(5), crate::first_finished(&mut tasks))
                .await
                .unwrap();
        assert_eq!(tasks[index].0, "fast");
        assert!(result.is_ok());

        // a panicking task is reported as an error
        let mut tasks: Vec<(&'static str, tokio::task::JoinHandle<()>)> = vec![
            ("pending", tokio::spawn(std::future::pending::<()>())),
            ("panics", tokio::spawn(async { panic!("boom") })),
        ];
        let (index, result) = crate::first_finished(&mut tasks).await;
        assert_eq!(tasks[index].0, "panics");
        assert!(result.unwrap_err().is_panic());
        for (_, task) in &tasks {
            task.abort();
        }
    }
}

// =====================================================================================
// Monitor review fixes: first CPU sample, kernel threads, fault baselines, net-wait
// pruning mid-scan, io inode availability, per-interval UDP flag, socket reset on pid
// reuse, GPU field mapping, taskstats/delayacct handling, and real-/proc scans on a
// multi-threaded runtime (block_in_place panics on a current_thread one).
// =====================================================================================
#[cfg(test)]
mod monitor_review_tests {
    use std::{
        collections::{HashMap, HashSet},
        net::{IpAddr, Ipv4Addr},
        sync::{Arc, Mutex},
    };

    use linux_taskstats::TaskStats;
    use nvml_wrapper::{
        error::NvmlError,
        struct_wrappers::device::{MemoryInfo, ProcessUtilizationSample, Utilization},
        structs::device::UtilizationInfo,
    };
    use panhandle_common::{NetStats, NetWaitEvent, SocketStatsEvent};

    use crate::{
        monitor_cpu_usage::*, monitor_gpu_usage::*, monitor_io_usage::*, monitor_network_usage::*,
        monitor_process_bounds::*, procfs_helpers::*,
    };

    fn own_pid_list() -> Option<Vec<u32>> {
        Some(vec![std::process::id()])
    }

    // --- cpu: the first sample has no baseline and isn't reported ---

    #[tokio::test(flavor = "multi_thread")]
    async fn cpu_first_poll_reports_nothing_then_samples() {
        let (hostname, addr, url) = (
            Arc::new("h".to_string()),
            Arc::new(String::new()),
            Arc::new(String::new()),
        );
        let (mut busy, mut times, mut stats, mut sampled_at) =
            (None, HashMap::new(), HashMap::new(), None);
        let pid = std::process::id();
        for poll in 0..2 {
            monitor_cpu_usage(
                &own_pid_list(),
                &false,
                &false,
                &false,
                &false,
                &hostname,
                &addr,
                &url,
                &false,
                &mut busy,
                &mut times,
                &mut stats,
                &mut sampled_at,
                1,
            )
            .await
            .unwrap();
            assert!(busy.is_some() && sampled_at.is_some());
            // the first poll only records the baseline; the second folds in a sample
            assert_eq!(stats[&pid].sample_count, poll);
        }
    }

    // --- kernel thread filter ---

    #[test]
    fn kernel_threads_are_recognised() {
        assert!(is_kernel_thread(2, 0, 0), "kthreadd");
        assert!(is_kernel_thread(100, 2, 0), "child of kthreadd");
        assert!(is_kernel_thread(100, 1, PF_KTHREAD));
        assert!(!is_kernel_thread(100, 1, 0));
        assert!(!is_kernel_thread(1, 0, 0), "init isn't a kernel thread");

        let me = procfs::process::Process::myself().unwrap().stat().unwrap();
        assert!(!stat_is_kernel_thread(&me));
        if let Ok(kthreadd) = procfs::process::Process::new(2).and_then(|p| p.stat()) {
            assert!(stat_is_kernel_thread(&kthreadd));
        }
    }

    #[test]
    fn process_scan_lists_ourselves() {
        let mut visited = HashSet::new();
        let listed = for_each_process(|pid, _| {
            visited.insert(pid);
        })
        .unwrap();
        let pid = std::process::id();
        assert!(listed.contains(&pid) && visited.contains(&pid));

        // with a filter, only the listed pids are opened, and the filter is returned
        let filter = [pid, u32::MAX];
        let mut visited = Vec::new();
        let listed = for_each_target_process(Some(&filter), |pid, _| visited.push(pid)).unwrap();
        assert_eq!(visited, vec![pid]);
        assert_eq!(listed, HashSet::from(filter));
    }

    // --- major faults: per-interval deltas, first-sight baseline, new processes ---

    #[test]
    fn faults_first_sight_is_a_baseline_unless_process_is_new() {
        let mut state = FaultMonitorState::default();
        let old = ProcKey::new(10, 50);
        state.begin_poll(Some(1000));
        // first poll: even a huge lifetime count is only a baseline
        assert_eq!(state.observe(old, 9000, 7, 1), (0, 0));

        state.begin_poll(Some(2000));
        assert_eq!(
            state.observe(old, 9100, 7, 2),
            (100, 0),
            "delta, not lifetime"
        );
        // first seen now but started before the previous poll: baseline only
        assert_eq!(state.observe(ProcKey::new(11, 900), 500, 0, 2), (0, 0));
        // started since the previous poll: all its faults happened this interval
        assert_eq!(state.observe(ProcKey::new(12, 1000), 300, 4, 2), (300, 4));
        assert_eq!(state.observe(ProcKey::new(13, 1500), 60, 0, 2), (60, 0));

        state.begin_poll(Some(3000));
        assert_eq!(state.observe(ProcKey::new(12, 1000), 300, 4, 3), (0, 0));
    }

    // --- bounds: net-wait pruning only drops entries that existed before the scan ---

    #[test]
    fn prune_net_wait_keeps_pids_added_mid_scan() {
        let net_wait: SharedNetWaitMap = Arc::new(Mutex::new(HashMap::new()));
        apply_net_wait_events(&net_wait, &[NetWaitEvent::new(1, 1_000_000)]);
        apply_net_wait_events(&net_wait, &[NetWaitEvent::new(2, 1_000_000)]);
        let existed: HashSet<u32> = net_wait.lock().unwrap().keys().copied().collect();

        // pid 3 was born after readdir went past it, and recorded a wait mid-scan
        apply_net_wait_events(&net_wait, &[NetWaitEvent::new(3, 1_000_000)]);
        let scan = BoundsScan {
            listed: HashSet::from([1]),
            starttimes: HashMap::from([(1, 5)]),
        };
        let mut map = net_wait.lock().unwrap();
        finish_bounds_scan(&mut map, Some(&scan), &existed, 1000);
        let mut kept: Vec<u32> = map.keys().copied().collect();
        kept.sort();
        assert_eq!(kept, vec![1, 3], "pid 2 exited; pid 3 is new and kept");

        // a listed pid whose stat couldn't be read keeps its totals
        let scan = BoundsScan {
            listed: HashSet::from([1, 3]),
            starttimes: HashMap::new(),
        };
        let existed: HashSet<u32> = map.keys().copied().collect();
        prune_net_wait(&mut map, &scan, &existed);
        assert_eq!(map.len(), 2);
    }

    // --- io: reported by fd count / I/O, inodes unavailable without `ino:` ---

    #[test]
    fn io_skip_uses_fd_count_and_io() {
        assert!(!io_entry_is_reported([0; 4], 0));
        assert!(io_entry_is_reported([0; 4], 3), "open fds but no I/O yet");
        assert!(io_entry_is_reported([0, 1, 0, 0], 0));
    }

    #[test]
    fn io_unique_inodes_availability() {
        assert_eq!(
            unique_inodes_result(5, false, false, 0),
            UniqueInodes::Unavailable,
            "fds but no ino: line (kernel < 5.14)"
        );
        assert_eq!(
            unique_inodes_result(0, false, false, 0),
            UniqueInodes::Exact(0)
        );
        assert_eq!(
            unique_inodes_result(4, true, false, 3),
            UniqueInodes::Exact(3)
        );
        assert_eq!(
            unique_inodes_result(4, true, true, 3),
            UniqueInodes::AtLeast(3)
        );
        assert_eq!(UniqueInodes::Unavailable.to_string(), "n/a");
        assert_eq!(UniqueInodes::AtLeast(7).to_string(), "7+");

        let fmt = |inodes| {
            let json = format_io_json(
                false, 1, "x", None, None, None, None, None, 0, 0, 0, 0, 2, inodes,
            );
            let prose = format_io_prose(
                false, 1, "x", None, None, None, None, None, 0, 0, 0, 0, 2, inodes,
            );
            (
                serde_json::from_str::<serde_json::Value>(&json).unwrap(),
                prose,
            )
        };
        let (json, prose) = fmt(UniqueInodes::Unavailable);
        assert!(json.get("Unique_Inodes").is_none());
        assert!(prose.ends_with("Unique Inodes: n/a"));
        let (json, _) = fmt(UniqueInodes::AtLeast(4096));
        assert_eq!(json["Unique_Inodes"], 4096);
        assert_eq!(json["Unique_Inodes_Lower_Bound"], true);
        let (json, _) = fmt(UniqueInodes::Exact(2));
        assert_eq!(json["Unique_Inodes"], 2);
        assert!(json.get("Unique_Inodes_Lower_Bound").is_none());
    }

    #[test]
    fn io_inode_count_is_capped_and_cached() {
        let pid = std::process::id() as i32;
        let _files: Vec<_> = (0..3).map(|_| tempfile::tempfile().unwrap()).collect();
        assert!(count_fds(pid) >= 3);
        match count_unique_inodes(pid, 1) {
            UniqueInodes::AtLeast(n) => assert!(n <= 1),
            UniqueInodes::Unavailable => {}
            other => panic!("expected a lower bound, got {:?}", other),
        }

        let mut state = IoMonitorState::default();
        let key = ProcKey::new(1, 1);
        let counts = std::cell::Cell::new(0);
        let count = || {
            counts.set(counts.get() + 1);
            UniqueInodes::Exact(5)
        };
        state.inodes(key, 5, 1, count);
        state.inodes(key, 5, 2, count);
        assert_eq!(counts.get(), 1, "unchanged fd count isn't recounted");
        state.inodes(key, 6, 3, count);
        assert_eq!(counts.get(), 2, "a changed fd count is recounted");
        for seq in 4..4 + INODE_RECOUNT_POLLS as u64 {
            state.inodes(key, 6, seq, count);
        }
        assert_eq!(counts.get(), 3, "recounted every INODE_RECOUNT_POLLS polls");
        state.finish_scan(Some(&HashSet::new()), 100);
        assert!(state.is_empty());
    }

    // --- network: UDP socket count across polls, socket reset on pid reuse, wildcard binds ---

    #[test]
    fn udp_count_persists_across_reports() {
        let net_stats: SharedNetStats = Arc::new(Mutex::new(HashMap::new()));
        let mut e = SocketStatsEvent::new(5);
        e.udp_sockets_delta = 1;
        apply_socket_stats_event(&net_stats, &e);
        apply_socket_stats_event(&net_stats, &e);
        assert_eq!(snapshot_net_stats(&net_stats)[0].1.udp_sockets, 2);
        // a poll doesn't reset it: the sockets are still open
        assert_eq!(snapshot_net_stats(&net_stats)[0].1.udp_sockets, 2);
        e.udp_sockets_delta = -1;
        apply_socket_stats_event(&net_stats, &e);
        assert_eq!(snapshot_net_stats(&net_stats)[0].1.udp_sockets, 1);
    }

    #[test]
    fn pid_reuse_socket_reset_keeps_new_deltas() {
        let net_stats: SharedNetStats = Arc::new(Mutex::new(HashMap::new()));
        let mut e = SocketStatsEvent::new(9);
        e.bytes_sent_delta = 1000;
        e.tcp_established_delta = 2;
        apply_socket_stats_event(&net_stats, &e);
        let (_, old) = snapshot_net_stats(&net_stats)[0];

        // the new holder of pid 9 sends 50 bytes before the reset runs
        let mut e = SocketStatsEvent::new(9);
        e.bytes_sent_delta = 50;
        e.tcp_established_delta = 1;
        apply_socket_stats_event(&net_stats, &e);

        let mut map = net_stats.lock().unwrap();
        subtract_net_snapshot(map.get_mut(&9).unwrap(), &old);
        assert_eq!(map[&9].bytes_sent, 50);
        assert_eq!(map[&9].tcp_established, 1);
        let mut zero = NetStats::default();
        subtract_net_snapshot(&mut zero, &old);
        assert_eq!(zero.bytes_sent, 0, "saturates");
    }

    #[test]
    fn wildcard_bound_sockets_report_any_interface() {
        let table: SocketTable = HashMap::from([
            (1, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            (2, IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ]);
        let any = Some(("any".to_string(), "*".to_string()));
        assert_eq!(match_owned_sockets(&[1], &table, &[]), any);
        assert_eq!(match_owned_sockets(&[2, 1], &table, &[]), any);
        assert_eq!(match_owned_sockets(&[2], &table, &[]), None);
        assert_eq!(ANY_INTERFACE, ("any", "*"));
    }

    // --- tracking cap boundaries ---

    #[test]
    fn tracking_cap_boundaries() {
        assert_eq!(tracking_cap_for(None), DEFAULT_TRACKING_CAP);
        assert_eq!(tracking_cap_for(Some(0)), DEFAULT_TRACKING_CAP);
        assert_eq!(tracking_cap_for(Some(32_768)), 65_536);
        assert_eq!(tracking_cap_for(Some(524_288)), 1 << 20);
        assert_eq!(tracking_cap_for(Some(524_289)), MAX_TRACKING_CAP);
        assert_eq!(MAX_TRACKING_CAP, 1 << 20);
    }

    // --- GPU: each NVML field fails independently ---

    fn sample(pid: u32, sm: u32) -> ProcessUtilizationSample {
        ProcessUtilizationSample {
            pid,
            timestamp: 0,
            sm_util: sm,
            mem_util: 2,
            enc_util: 0,
            dec_util: 0,
        }
    }

    #[test]
    fn gpu_mapping_zeroes_unsupported_and_missing_fields() {
        // an A100-like GPU: no NVENC/NVDEC, idle (no processes)
        let reading = GpuReading {
            uuid: Ok("GPU-abc".into()),
            utilization: Ok(Utilization {
                gpu: 40,
                memory: 30,
            }),
            memory: Ok(MemoryInfo {
                free: 0,
                reserved: 0,
                total: 0,
                used: 2048 * 1024 * 1024,
                version: 2,
            }),
            encoder: Err(NvmlError::NotSupported),
            decoder: Err(NvmlError::NotSupported),
            temperature: Ok(55),
            processes: Err(NvmlError::NotFound),
        };
        let s = map_gpu_reading(0, reading);
        assert_eq!(s.uuid, "GPU-abc");
        assert_eq!((s.gpu_percent, s.vram_percent, s.vram_mb), (40, 30, 2048));
        assert_eq!((s.encoder_percent, s.decoder_percent), (0, 0));
        assert_eq!(s.temperature, Some(55));
        assert!(s.processes.is_empty());

        // everything failing still gives a report, keyed by index
        let reading = GpuReading {
            uuid: Err(NvmlError::NotSupported),
            utilization: Err(NvmlError::NotSupported),
            memory: Err(NvmlError::NotFound),
            encoder: Ok(UtilizationInfo {
                utilization: 12,
                sampling_period: 0,
            }),
            decoder: Err(NvmlError::Unknown),
            temperature: Err(NvmlError::NotSupported),
            processes: Ok(vec![sample(7, 10), sample(8, 1), sample(7, 30)]),
        };
        let s = map_gpu_reading(3, reading);
        assert_eq!(s.uuid, "3");
        assert_eq!((s.gpu_percent, s.vram_mb, s.encoder_percent), (0, 0, 12));
        assert_eq!(s.processes.len(), 2, "deduped by pid");
        assert_eq!(
            (s.processes[0].pid, s.processes[0].sm),
            (7, 20),
            "averaged over the interval's samples"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gpu_monitor_runs_with_or_without_a_driver() {
        let mut monitor = GpuMonitor::new();
        let s = Arc::new(String::new());
        monitor_gpu_usage(
            &mut monitor,
            &false,
            &false,
            &false,
            &false,
            &false,
            &s,
            &s,
            &s,
            &own_pid_list(),
        )
        .await
        .unwrap();
    }

    // --- bounds: taskstats failures and delay accounting off ---

    #[test]
    fn taskstats_panics_and_errors_are_contained() {
        let panicked = guarded_taskstats_query(|| -> Result<TaskStats, linux_taskstats::Error> {
            panic!("copy_from_slice: source slice length does not match")
        });
        assert!(matches!(panicked, TaskstatsQuery::Panicked));
        let failed = guarded_taskstats_query(|| Err(linux_taskstats::Error::NoFamilyId));
        assert!(matches!(failed, TaskstatsQuery::Failed));
    }

    #[test]
    fn taskstats_layout_check_only_separates_v15() {
        for version in [1, 8, 13, 14, 16, 17, 18] {
            assert!(taskstats_layout_matches(version, false), "v{version}");
            assert!(!taskstats_layout_matches(version, true), "v{version}");
        }
        assert!(!taskstats_layout_matches(15, false));
        assert!(taskstats_layout_matches(15, true));
    }

    #[test]
    fn taskstats_reply_with_another_layout_is_not_used() {
        let query = |version: u16| {
            let mut reply = vec![0u8; std::mem::size_of::<linux_taskstats::taskstats>()];
            reply[..2].copy_from_slice(&version.to_ne_bytes());
            guarded_taskstats_query(|| Ok(TaskStats::from(&reply[..])))
        };
        // exactly one of the two layouts is the one this test was built with
        let (v15, v16) = (query(15), query(16));
        assert!(matches!(
            (&v15, &v16),
            (TaskstatsQuery::LayoutMismatch(15), TaskstatsQuery::Ok(_))
                | (TaskstatsQuery::Ok(_), TaskstatsQuery::LayoutMismatch(16))
        ));
    }

    #[test]
    fn taskstats_disabled_when_every_first_poll_query_fails() {
        let fresh = || BoundMonitorState {
            delayacct: true,
            taskstats_disabled: false,
            taskstats_checked: false,
            taskstats_permanently_disabled: false,
            polls_until_reprobe: 0,
        };
        let mut state = fresh();
        state.finish_taskstats_check(0, 0);
        assert_eq!(
            state.fields(),
            BoundFields::All,
            "no queries yet: undecided"
        );
        state.finish_taskstats_check(10, 0);
        assert_eq!(state.fields(), BoundFields::NetworkOnly);

        let mut state = fresh();
        state.finish_taskstats_check(10, 1);
        assert_eq!(state.fields(), BoundFields::All);
        // only the first poll decides
        state.finish_taskstats_check(10, 0);
        assert_eq!(state.fields(), BoundFields::All);

        let mut state = fresh();
        state.delayacct = false;
        assert_eq!(state.fields(), BoundFields::NoDelayacct);
        state.disable_taskstats("test");
        assert_eq!(state.fields(), BoundFields::NetworkOnly);
    }

    #[test]
    fn delayacct_sysctl_parsing() {
        assert!(!parse_task_delayacct(Some("0\n".into())));
        assert!(parse_task_delayacct(Some("1\n".into())));
        assert!(parse_task_delayacct(None), "no sysctl: always on");
    }

    #[test]
    fn delayacct_off_formatting() {
        let values = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let prose = format_bound_prose(BoundFields::NoDelayacct, false, 1, "x", None, None, values);
        assert_eq!(
            prose,
            "Type: bound, PID: 1, Comm: x, CPU Wait Count: 1, CPU Wait Time MS: 2, \
            Voluntary Ctx Switches: 3, Nonvoluntary Ctx Switches: 4, \
            BlkIO Wait Count: n/a, BlkIO Wait Time MS: n/a, \
            Swapin Wait Count: n/a, Swapin Wait Time MS: n/a, \
            Page Wait Count: n/a, Page Wait Time MS: n/a, \
            Network Wait Count: 11, Network Wait Time MS: 12"
        );
        let json: serde_json::Value = serde_json::from_str(&format_bound_json(
            BoundFields::NoDelayacct,
            false,
            1,
            "x",
            None,
            None,
            values,
        ))
        .unwrap();
        for key in ["BlkIO_Wait_Count", "Swapin_Wait_Time_MS", "Page_Wait_Count"] {
            assert!(json.get(key).is_none(), "{} omitted", key);
        }
        assert_eq!(json["CPU_Wait_Count"], 1);
        assert_eq!(json["Network_Wait_Time_MS"], 12);

        let json: serde_json::Value = serde_json::from_str(&format_bound_json(
            BoundFields::NetworkOnly,
            false,
            1,
            "x",
            None,
            None,
            values,
        ))
        .unwrap();
        assert!(json.get("CPU_Wait_Count").is_none());
        assert_eq!(json["Network_Wait_Count"], 11);
    }

    // --- real /proc scans on a multi-threaded runtime ---

    #[tokio::test(flavor = "multi_thread")]
    async fn proc_scanning_monitors_run_on_multi_thread_runtime() {
        let s = Arc::new(String::new());
        let mine = own_pid_list();
        for pid_list in [&mine, &None] {
            let mut io_monitor = IoMonitor::new(std::time::Duration::from_secs(1));
            monitor_io_usage(
                &false,
                &false,
                &false,
                &false,
                &false,
                &s,
                &s,
                &s,
                pid_list,
                &mut io_monitor,
            )
            .await
            .unwrap();
            if pid_list.is_some() {
                assert!(
                    !io_monitor.state().unwrap().is_empty(),
                    "our own process has open fds"
                );
            }
            get_major_faults(
                u64::MAX,
                &false,
                &false,
                &false,
                &false,
                &s,
                &s,
                &s,
                &false,
                pid_list,
            )
            .await;
            get_all_memory_usage(&false, &false, &false, &false, &s, &s, &s, &false, pid_list)
                .await;
        }

        // bounds needs the taskstats netlink family; without privileges it reports
        // network waits only (or nothing), but it mustn't panic
        let net_wait: SharedNetWaitMap = Arc::new(Mutex::new(HashMap::new()));
        let mut state = BoundMonitorState::new();
        monitor_process_bounds(
            &false, &false, &false, &false, &s, &s, &s, &false, &net_wait, &mine, &mut state,
        )
        .await;

        let net_stats: SharedNetStats = Arc::new(Mutex::new(HashMap::new()));
        let mut e = SocketStatsEvent::new(std::process::id());
        e.bytes_sent_delta = 1;
        e.udp_sockets_delta = 1;
        apply_socket_stats_event(&net_stats, &e);
        monitor_network_usage(
            &net_stats, &false, &false, &false, &false, &false, &s, &s, &s, None, &mine,
        )
        .await
        .unwrap();
        let map = net_stats.lock().unwrap();
        assert_eq!(
            map[&std::process::id()].udp_sockets,
            1,
            "an open socket's count survives the poll"
        );
    }
}

#[cfg(test)]
mod supervision_tests {
    use crate::exit_when_monitor_stops;

    // a stopped monitor ends panhandle, unless exiting would also lift LSM blocking
    #[test]
    fn monitor_stop_exits_only_without_blocking() {
        assert!(exit_when_monitor_stops(false));
        assert!(!exit_when_monitor_stops(true));
    }
}

// =====================================================================================
// Round 3: monitor and output/config review fixes
// =====================================================================================
#[cfg(test)]
mod round3_review_tests {
    use std::{
        collections::HashMap,
        io::Write,
        net::{IpAddr, Ipv4Addr},
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use nvml_wrapper::{error::NvmlError, struct_wrappers::device::ProcessUtilizationSample};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::{
        helpers::*, input_configs::*, monitor_cpu_usage::*, monitor_gpu_usage::*,
        monitor_io_usage::*, monitor_network_usage::*, monitor_process_bounds::*,
    };
    use panhandle::error::PanhandleError;
    use panhandle::procfs_helpers::ProcKey;

    // ---- O1: log text is not interpreted as colour markup ----

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn log_markup_like_text_is_written_unchanged() {
        use log::Log;
        let buf = SharedBuf::default();
        let logger = simplelog::WriteLogger::new(
            log::LevelFilter::Info,
            simplelog::Config::default(),
            buf.clone(),
        );
        let message = "argv: <red>rm</red> <hidden>secret</hidden> <bold>";
        logger.log(
            &log::Record::builder()
                .level(log::Level::Info)
                .args(format_args!("{}", message))
                .build(),
        );
        logger.flush();
        let written = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(written.contains(message), "{written:?}");
    }

    // ---- M1: separate event and report lanes ----

    struct Recording {
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl OutputDelivery for Recording {
        async fn deliver(&mut self, message: &str) -> bool {
            self.seen.lock().unwrap().push(message.to_string());
            true
        }
    }

    struct Stalled;

    impl OutputDelivery for Stalled {
        async fn deliver(&mut self, _message: &str) -> bool {
            std::future::pending::<()>().await;
            true
        }
    }

    #[tokio::test]
    async fn queued_events_are_sent_before_queued_reports() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (queue, worker) = spawn_output_worker_with(
            Recording { seen: seen.clone() },
            Arc::new("node1".to_string()),
            false,
            16,
            Duration::from_secs(5),
        );
        // the current-thread runtime doesn't run the worker until this test yields
        for i in 0..3 {
            assert!(queue.push_report(format!("report {i}")).await);
        }
        for i in 0..3 {
            assert!(queue.push(format!("event {i}")));
        }
        assert_eq!((queue.queued_events(), queue.queued_reports()), (3, 3));
        tokio::time::sleep(Duration::from_millis(50)).await;
        worker.request_shutdown();
        worker.join.await.unwrap();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            [
                "event 0", "event 1", "event 2", "report 0", "report 1", "report 2"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn full_report_lane_waits_then_drops_and_counts_separately() {
        let (queue, worker) = spawn_output_worker_with(
            Stalled,
            Arc::new("node1".to_string()),
            false,
            2,
            Duration::from_secs(1),
        );
        assert!(queue.push_report("r0".to_string()).await);
        // r0 is taken by the worker (and stalls there); two more fill the lane
        tokio::task::yield_now().await;
        assert!(queue.push_report("r1".to_string()).await);
        assert!(queue.push_report("r2".to_string()).await);
        let start = tokio::time::Instant::now();
        assert!(!queue.push_report("r3".to_string()).await);
        assert!(start.elapsed() >= REPORT_SEND_TIMEOUT, "waited for room");
        // right after a timeout, reports don't wait again
        let start = tokio::time::Instant::now();
        assert!(!queue.push_report("r4".to_string()).await);
        assert!(start.elapsed() < REPORT_SEND_TIMEOUT);
        assert_eq!(queue.dropped_reports(), 2);
        // the event lane is separate: still has room, nothing counted against it
        assert!(queue.push("e0".to_string()));
        assert_eq!(queue.dropped_events(), 0);
        assert_eq!(queue.dropped(), 2);
        worker.join.abort();
    }

    #[test]
    fn queue_memory_is_bounded_by_both_byte_caps() {
        const { assert!(REPORT_QUEUE_MAX_BYTES <= OUTPUT_QUEUE_MAX_BYTES) };
        const { assert!(OUTPUT_QUEUE_MAX_BYTES + REPORT_QUEUE_MAX_BYTES <= 32 * 1024 * 1024) };
        assert!(REPORT_SEND_TIMEOUT < Duration::from_secs(5));
    }

    // ---- M2/M3/M4/M11/M25: GPU ----

    #[test]
    fn gpu_process_lines_include_sm() {
        let plain = format_gpu_prose(
            false, 1, "train", None, None, None, None, 0, "GPU-a", 77, 10, 0, 0,
        );
        assert!(plain.contains("SM: 77%, VRAM: 10%"), "{plain}");
        let json = format_gpu_process_json(
            false, 1, "train", None, None, None, None, 0, "GPU-a", 77, 10, 0, 0,
        );
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["SM_Percent"], 77);
    }

    #[test]
    fn gpu_summary_has_index_and_uuid_and_omits_unknown_temperature() {
        let json = format_gpu_summary_json(2, "GPU-x", 1, 2, 3, 4, 5, None);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["GPU_ID"], "GPU-x");
        assert_eq!(v["GPU_UUID"], "GPU-x");
        assert_eq!(v["GPU_Index"], 2);
        assert!(v.get("Temperature_C").is_none());
        let plain = format_gpu_summary_prose("GPU-x", 1, 2, 3, 4, 5, None);
        assert!(!plain.contains("Temperature"), "{plain}");
        assert!(!plain.contains("0°C"));
    }

    fn sample(pid: u32, timestamp: u64) -> ProcessUtilizationSample {
        ProcessUtilizationSample {
            pid,
            timestamp,
            sm_util: 0,
            mem_util: 0,
            enc_util: 0,
            dec_util: 0,
        }
    }

    #[test]
    fn gpu_last_seen_timestamp_advances() {
        assert_eq!(newest_sample_timestamp(None, &Ok(vec![])), None);
        assert_eq!(
            newest_sample_timestamp(None, &Ok(vec![sample(1, 5), sample(2, 9)])),
            Some(9)
        );
        assert_eq!(
            newest_sample_timestamp(Some(12), &Ok(vec![sample(1, 5)])),
            Some(12)
        );
        assert_eq!(
            newest_sample_timestamp(Some(12), &Err(NvmlError::NotFound)),
            Some(12)
        );
    }

    #[test]
    fn nvml_retry_and_reinit_classification() {
        assert!(nvml_error_needs_reinit(&NvmlError::Uninitialized));
        assert!(nvml_error_needs_reinit(&NvmlError::DriverNotLoaded));
        assert!(nvml_error_needs_reinit(&NvmlError::GpuLost));
        assert!(nvml_error_needs_reinit(&NvmlError::Unknown));
        assert!(!nvml_error_needs_reinit(&NvmlError::NotSupported));
        assert!(!nvml_error_needs_reinit(&NvmlError::NotFound));

        let mut retry = NvmlRetry::default();
        retry.restart();
        let due: Vec<bool> = (0..NVML_RETRY_POLLS * 2).map(|_| retry.due()).collect();
        assert_eq!(
            due.iter().filter(|d| **d).count() as u32,
            NVML_RETRY_POLLS + 1
        );
        assert!(due[NVML_RETRY_POLLS as usize - 1], "due on the 10th poll");
        assert!(!due[..NVML_RETRY_POLLS as usize - 1].iter().any(|d| *d));
    }

    // ---- M6/M7: io watchdog, inode recount, staggered starts ----

    #[test]
    fn io_watchdog_is_at_least_thirty_seconds() {
        assert_eq!(
            io_scan_watchdog(Duration::from_secs(5)),
            Duration::from_secs(30)
        );
        assert_eq!(
            io_scan_watchdog(Duration::from_secs(60)),
            Duration::from_secs(60)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn io_monitor_scans_own_process_through_its_handle() {
        let s = Arc::new(String::new());
        let mut monitor = IoMonitor::new(Duration::from_secs(1));
        monitor_io_usage(
            &false,
            &false,
            &false,
            &false,
            &false,
            &s,
            &s,
            &s,
            &Some(vec![std::process::id()]),
            &mut monitor,
        )
        .await
        .unwrap();
        assert!(!monitor.is_stalled());
        assert_eq!(monitor.state().unwrap().len(), 1);
        let proc = procfs::process::Process::myself().unwrap();
        assert!(!matches!(
            count_process_unique_inodes(&proc, MAX_FDINFO_READS),
            UniqueInodes::Exact(0)
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stalled_io_scan_skips_polls_until_it_finishes() {
        async fn poll(monitor: &mut IoMonitor) {
            let s = Arc::new(String::new());
            monitor_io_usage(
                &false,
                &false,
                &false,
                &false,
                &false,
                &s,
                &s,
                &s,
                &Some(vec![std::process::id()]),
                monitor,
            )
            .await
            .unwrap();
        }
        // a zero watchdog: a scan that doesn't finish immediately counts as stalled
        let mut monitor = IoMonitor::with_watchdog(Duration::ZERO);
        poll(&mut monitor).await;
        if !monitor.is_stalled() {
            return; // the scan beat the zero timeout; nothing to check
        }
        assert!(
            monitor.state().is_none(),
            "the stalled scan holds the cache"
        );
        // a poll while it's still running is skipped, not overlapped
        tokio::time::sleep(Duration::from_secs(2)).await;
        // after it finished, the next poll takes the cache back before scanning again
        poll(&mut monitor).await;
        assert!(monitor.is_stalled() || monitor.state().is_some());
    }

    #[test]
    fn monitor_starts_are_spread_over_the_poll_period() {
        assert_eq!(crate::poll_start_offset(7, 0, 7), Duration::ZERO);
        assert_eq!(crate::poll_start_offset(7, 3, 7), Duration::from_secs(3));
        assert!(crate::poll_start_offset(10, 6, 7) < Duration::from_secs(10));
        assert_eq!(crate::poll_start_offset(10, 1, 0), Duration::from_secs(10));
    }

    // ---- M10: IPv4-mapped IPv6 socket addresses ----

    #[test]
    fn mapped_ipv6_socket_matches_ipv4_interface() {
        use network_interface::{Addr, NetworkInterface, V4IfAddr};
        let eth0 = NetworkInterface {
            name: "eth0".to_string(),
            addr: vec![Addr::V4(V4IfAddr {
                ip: Ipv4Addr::new(10, 1, 2, 3),
                broadcast: None,
                netmask: None,
            })],
            mac_addr: None,
            index: 2,
            internal: false,
        };
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        let table: SocketTable = HashMap::from([(42u64, mapped)]);
        assert_eq!(
            match_owned_sockets(&[42], &table, &[eth0]),
            Some(("eth0".to_string(), "10.1.2.3".to_string()))
        );
    }

    // ---- M12/M13/M15: bounds ----

    #[test]
    fn taskstats_failure_is_reprobed_but_a_panic_is_final() {
        let mut state = BoundMonitorState {
            delayacct: true,
            taskstats_disabled: false,
            taskstats_checked: false,
            taskstats_permanently_disabled: false,
            polls_until_reprobe: 0,
        };
        state.begin_poll();
        state.finish_taskstats_check(5, 0);
        assert_eq!(state.fields(), BoundFields::NetworkOnly);
        for _ in 0..TASKSTATS_REPROBE_POLLS - 1 {
            state.begin_poll();
            assert_eq!(state.fields(), BoundFields::NetworkOnly);
        }
        state.begin_poll();
        assert_eq!(state.fields(), BoundFields::All, "re-probed");
        state.finish_taskstats_check(5, 2);
        assert_eq!(state.fields(), BoundFields::All);

        state.disable_taskstats("test");
        for _ in 0..TASKSTATS_REPROBE_POLLS * 3 {
            state.begin_poll();
        }
        assert_eq!(state.fields(), BoundFields::NetworkOnly, "a panic is final");
    }

    #[test]
    fn reused_pid_keeps_the_new_process_net_waits() {
        let mut map: HashMap<u32, NetWaitStat> = HashMap::new();
        let net_wait: SharedNetWaitMap = Arc::new(Mutex::new(HashMap::new()));
        let ev = |ns| panhandle_common::NetWaitEvent::new(7, ns);
        apply_net_wait_events(&net_wait, &[ev(1_000_000), ev(1_000_000)]);
        map.extend(net_wait.lock().unwrap().drain());
        assert_eq!(net_wait_for(&mut map, ProcKey::new(7, 50), 1), (2, 2));
        // the old process exits, a new one gets pid 7 and waits once before the poll
        let stat = map.get_mut(&7).unwrap();
        stat.count += 1;
        stat.total_ns += 3_000_000;
        assert_eq!(net_wait_for(&mut map, ProcKey::new(7, 60), 2), (1, 3));
    }

    #[test]
    fn net_wait_batch_takes_every_event() {
        let net_wait: SharedNetWaitMap = Arc::new(Mutex::new(HashMap::new()));
        let events: Vec<_> = (0..5)
            .map(|i| panhandle_common::NetWaitEvent::new(i % 2, 10))
            .collect();
        apply_net_wait_events(&net_wait, &events);
        let map = net_wait.lock().unwrap();
        assert_eq!((map[&0].count, map[&1].count), (3, 2));
    }

    // ---- M14: caught panics ----

    #[test]
    fn caught_panics_are_flagged_for_the_panic_hook() {
        assert!(!panic_is_caught());
        let inside = catch_unwind_quietly(panic_is_caught);
        assert_eq!(inside.ok(), Some(true));
        assert!(catch_unwind_quietly(|| panic!("expected")).is_err());
        assert!(!panic_is_caught(), "flag cleared afterwards");
    }

    // ---- M16: steal time ----

    #[test]
    fn system_busy_excludes_steal_and_idle() {
        let line = "cpu  100 10 50 1000 20 5 5 400 0 0\ncpu0 100 10 50 1000 20 5 5 400 0 0\n";
        let text = format!(
            "{line}intr 0\nctxt 0\nbtime 0\nprocesses 0\nprocs_running 1\nprocs_blocked 0\n"
        );
        let stats = <procfs::KernelStats as procfs::FromReadSI>::from_read(
            text.as_bytes(),
            procfs::current_system_info(),
        )
        .unwrap();
        assert_eq!(system_busy_ticks(&stats.total), 100 + 10 + 50 + 5 + 5);
    }

    // ---- O3/O20: syslog sockets ----

    #[test]
    fn local_syslog_sockets_get_a_write_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let dgram = dir.path().join("dgram");
        let _server = std::os::unix::net::UnixDatagram::bind(&dgram).unwrap();
        match connect_syslog_unix_at(&dgram).unwrap() {
            syslog::LoggerBackend::Unix(socket) => {
                assert!(socket.write_timeout().unwrap().is_some())
            }
            _ => panic!("expected a datagram socket"),
        }
        let stream = dir.path().join("stream");
        let _listener = std::os::unix::net::UnixListener::bind(&stream).unwrap();
        match connect_syslog_unix_at(&stream).unwrap() {
            syslog::LoggerBackend::UnixStream(writer) => {
                assert!(writer.get_ref().write_timeout().unwrap().is_some())
            }
            _ => panic!("expected a stream socket"),
        }
        assert!(connect_syslog_unix_at(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn udp_syslog_binds_in_the_server_address_family() {
        let v4 = "192.0.2.1:514".parse().unwrap();
        let v6 = "[2001:db8::1]:514".parse().unwrap();
        assert!(udp_bind_address(&v4).is_ipv4());
        assert!(udp_bind_address(&v6).is_ipv6());
    }

    // ---- O4/O5/O19: HTTP failures, redirects ----

    async fn one_status_server(status: u16) -> (String, Arc<Mutex<usize>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ingest", listener.local_addr().unwrap());
        let hits = Arc::new(Mutex::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                *counter.lock().unwrap() += 1;
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 {status} X\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (url, hits)
    }

    /// A server that returns `status` once, then 200, so a retry can succeed.
    async fn status_once_then_ok_server(status: u16) -> (String, Arc<Mutex<usize>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ingest", listener.local_addr().unwrap());
        let hits = Arc::new(Mutex::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let n = {
                    let mut hits = counter.lock().unwrap();
                    *hits += 1;
                    *hits
                };
                let response = if n == 1 {
                    format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (url, hits)
    }

    #[test]
    fn http_client_builder_failure_does_not_fall_back_to_default_policy() {
        // user_agent rejects a NUL as a header value, which makes build() fail
        let err = http_client_from_builder(reqwest::Client::builder().user_agent("\0"))
            .expect_err("the injected builder error must be returned");
        assert!(err.is_builder(), "{err}");
    }

    #[test]
    fn http_retry_policy_covers_transient_statuses_only() {
        for status in [408, 429, 500, 503] {
            let err = HttpSendError::Status(reqwest::StatusCode::from_u16(status).unwrap());
            assert!(http_error_is_retryable(&err), "{status} is transient");
            assert!(
                !http_error_shows_endpoint_up(&err),
                "{status} must count as a failed delivery"
            );
        }
        for status in [301, 302] {
            let err = HttpSendError::Status(reqwest::StatusCode::from_u16(status).unwrap());
            assert!(!http_error_is_retryable(&err), "{status} is not retried");
            assert!(!http_error_shows_endpoint_up(&err));
        }
        for status in [400, 401, 403, 404, 422] {
            let err = HttpSendError::Status(reqwest::StatusCode::from_u16(status).unwrap());
            assert!(
                !http_error_is_retryable(&err),
                "{status} must not be retried"
            );
            assert!(
                http_error_shows_endpoint_up(&err),
                "a permanent 4xx proves the endpoint is up"
            );
        }
    }

    #[test]
    fn queue_backed_reports_do_not_initialize_the_fallback_http_client() {
        let called = std::cell::Cell::new(false);
        let client = inline_http_client(true, true, || {
            called.set(true);
            panic!("queue-backed report must not construct the fallback client");
        });
        assert!(client.is_none());
        assert!(!called.get());

        let client = inline_http_client(false, false, || {
            called.set(true);
            panic!("local-only report must not construct an HTTP client");
        });
        assert!(client.is_none());
        assert!(!called.get());
    }

    #[tokio::test]
    async fn transient_408_and_429_statuses_are_retried() {
        for status in [408, 429] {
            let (url, hits) = status_once_then_ok_server(status).await;
            send_http_post(&build_http_client().unwrap(), &url, "m", &false, &false)
                .await
                .unwrap_or_else(|e| panic!("{status} should be retried and then succeed: {e}"));
            assert_eq!(*hits.lock().unwrap(), 2, "{status} took one retry");
        }
    }

    #[tokio::test]
    async fn persistent_429_responses_open_the_delivery_circuit() {
        let (url, hits) = one_status_server(429).await;
        let mut delivery = RemoteDelivery::new(OutputSinks {
            client: Some(build_http_client().unwrap()),
            http: true,
            url: Arc::new(url),
            syslog: false,
            syslog_address: Arc::new(String::new()),
            hostname: Arc::new("node1".to_string()),
            json: false,
            debug: false,
        });
        for _ in 0..HTTP_CIRCUIT_FAILURE_THRESHOLD {
            assert!(!delivery.deliver("m").await);
        }
        let attempts = *hits.lock().unwrap();
        assert_eq!(
            u32::try_from(attempts).unwrap(),
            HTTP_CIRCUIT_FAILURE_THRESHOLD * (HTTP_MAX_RETRIES + 1),
            "each delivery exhausts its retry budget"
        );
        let start = Instant::now();
        assert!(
            !delivery.deliver("m").await,
            "the open circuit skips the send"
        );
        assert!(start.elapsed() < Duration::from_millis(100));
        assert_eq!(
            *hits.lock().unwrap(),
            attempts,
            "the skipped send never reaches the endpoint"
        );
    }

    #[tokio::test]
    async fn redirects_are_not_followed_and_are_errors() {
        let (url, hits) = one_status_server(302).await;
        let err = send_http_post(&build_http_client().unwrap(), &url, "m", &false, &false)
            .await
            .unwrap_err();
        assert_eq!(err.status().map(|s| s.as_u16()), Some(302));
        assert!(
            err.to_string().contains("redirects are not followed"),
            "{err}"
        );
        assert_eq!(*hits.lock().unwrap(), 1, "not retried, not followed");
        assert!(!http_error_shows_endpoint_up(&err));
    }

    #[tokio::test]
    async fn only_a_4xx_status_counts_as_the_endpoint_up() {
        let (url, hits) = one_status_server(403).await;
        let err = send_http_post(&build_http_client().unwrap(), &url, "m", &false, &false)
            .await
            .unwrap_err();
        assert!(http_error_shows_endpoint_up(&err));
        assert_eq!(*hits.lock().unwrap(), 1, "a permanent 4xx is not retried");
        let err = send_http_post(
            &build_http_client().unwrap(),
            "not a url",
            "m",
            &false,
            &false,
        )
        .await
        .unwrap_err();
        assert!(!http_error_shows_endpoint_up(&err), "builder error");
    }

    #[tokio::test]
    async fn rejected_http_send_is_not_delivered() {
        let (url, _) = one_status_server(400).await;
        let mut delivery = RemoteDelivery::new(OutputSinks {
            client: Some(build_http_client().unwrap()),
            http: true,
            url: Arc::new(url),
            syslog: false,
            syslog_address: Arc::new(String::new()),
            hostname: Arc::new("node1".to_string()),
            json: false,
            debug: false,
        });
        assert!(!delivery.deliver("m").await);
    }

    #[tokio::test]
    async fn failed_syslog_send_is_not_delivered() {
        let mut delivery = RemoteDelivery::new(OutputSinks {
            client: None,
            http: false,
            url: Arc::new(String::new()),
            syslog: true,
            syslog_address: Arc::new("127.0.0.1:1/tcp".to_string()),
            hostname: Arc::new("node1".to_string()),
            json: false,
            debug: false,
        });
        assert!(!delivery.deliver("m").await);
    }

    #[tokio::test]
    async fn local_only_delivery_needs_no_http_client() {
        let mut delivery = RemoteDelivery::new(OutputSinks {
            client: None,
            http: false,
            url: Arc::new(String::new()),
            syslog: false,
            syslog_address: Arc::new(String::new()),
            hostname: Arc::new("node1".to_string()),
            json: false,
            debug: false,
        });
        assert!(delivery.deliver("m").await);
    }

    #[tokio::test]
    async fn http_delivery_without_a_client_is_not_reported_as_delivered() {
        let mut delivery = RemoteDelivery::new(OutputSinks {
            client: None,
            http: true,
            url: Arc::new("http://127.0.0.1:1/".to_string()),
            syslog: false,
            syslog_address: Arc::new(String::new()),
            hostname: Arc::new("node1".to_string()),
            json: false,
            debug: false,
        });
        assert!(!delivery.deliver("m").await);
    }

    // ---- O9/O14/O15/O23: config ----

    #[tokio::test]
    async fn cli_comm_list_replaces_either_config_list() {
        let cli = RawArgs {
            comm_deny: Some(vec!["bad".to_string()]),
            ..Default::default()
        };
        let config = ConfigArgs {
            comm_allow: Some(vec!["good".to_string()]),
            ..Default::default()
        };
        let merged = merge_args(cli, config).await;
        assert_eq!(merged.comm_deny, Some(vec!["bad".to_string()]));
        assert_eq!(merged.comm_allow, None);

        // without a CLI list, the config's list is used
        let config = ConfigArgs {
            comm_allow: Some(vec!["good".to_string()]),
            ..Default::default()
        };
        let merged = merge_args(RawArgs::default(), config).await;
        assert_eq!(merged.comm_allow, Some(vec!["good".to_string()]));
    }

    #[test]
    fn list_entries_are_trimmed() {
        use clap::Parser;
        let args = RawArgs::try_parse_from([
            "panhandle",
            "--executables",
            "/bin/ls, /bin/cat",
            "--comm-deny",
            "a, b",
        ])
        .unwrap();
        let mut args = args;
        trim_list_entries(&mut args);
        assert_eq!(
            args.executables,
            Some(vec!["/bin/ls".to_string(), "/bin/cat".to_string()])
        );
        assert_eq!(args.comm_deny, Some(vec!["a".to_string(), "b".to_string()]));

        let mut args = RawArgs {
            include_uid: Some(vec!["1000".to_string(), " 1001".to_string()]),
            executables: Some(vec!["/bin/ls ".to_string()]),
            comm_allow: Some(vec![" x ".to_string()]),
            ..Default::default()
        };
        trim_list_entries(&mut args);
        assert_eq!(
            args.include_uid,
            Some(vec!["1000".to_string(), "1001".to_string()])
        );
        assert_eq!(args.executables, Some(vec!["/bin/ls".to_string()]));
        assert_eq!(args.comm_allow, Some(vec!["x".to_string()]));
    }

    #[test]
    fn executables_must_be_absolute() {
        assert!(validate_executable_paths(&["/bin/ls".to_string()]).is_ok());
        let err =
            validate_executable_paths(&["/bin/ls".to_string(), "ls".to_string()]).unwrap_err();
        assert!(err.contains("absolute") && err.contains("'ls'"), "{err}");
    }

    #[tokio::test]
    async fn duplicate_config_outputs_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for (name, body, kind) in [
            (
                "two_files.yaml",
                "output:\n  - file: /tmp/a.log\n  - file: /tmp/b.log\n",
                "file",
            ),
            (
                "two_http.yaml",
                "output:\n  - http: http://a/\n  - http: http://b/\n",
                "http",
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, body).unwrap();
            let err = load_config_args(path.to_string_lossy().into_owned())
                .await
                .unwrap_err();
            assert!(err.contains(&format!("more than one '{kind}'")), "{err}");
        }
        let path = dir.path().join("ok.yaml");
        std::fs::write(
            &path,
            "output:\n  - file: /tmp/a.log\n  - http: http://a/\n",
        )
        .unwrap();
        assert!(
            load_config_args(path.to_string_lossy().into_owned())
                .await
                .is_ok()
        );
    }

    // ---- O12: Unicode controls ----

    #[test]
    fn unicode_controls_and_bidi_overrides_are_escaped() {
        assert_eq!(escape_control_chars("a\u{85}b"), "a\\u{0085}b");
        assert_eq!(escape_control_chars("x\u{9b}y"), "x\\u{009b}y");
        assert_eq!(
            escape_control_chars("user\u{202E}fdp.exe"),
            "user\\u{202e}fdp.exe"
        );
        assert_eq!(
            escape_control_chars("\u{2066}\u{2069}"),
            "\\u{2066}\\u{2069}"
        );
        // ordinary non-ASCII text is untouched
        assert!(matches!(
            escape_control_chars("naïve 日本 \u{200D}"),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    // ---- O16: log file must be a regular file ----

    #[test]
    fn log_file_rejects_a_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo.log");
        let c_path = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let start = std::time::Instant::now();
        let err = open_log_file(&fifo).unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(2), "didn't block");
        assert!(err.to_string().contains("not a regular file"), "{err}");

        // a regular file still works and is left blocking
        let path = dir.path().join("ok.log");
        let (file, _) = open_log_file(&path).unwrap();
        use std::os::fd::AsRawFd;
        // SAFETY: F_GETFL on an fd we own
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
    }

    // ---- O17: monotonic error log limiter ----

    #[test]
    fn error_log_limiter_logs_first_then_suppresses() {
        let limiter = ErrorLogLimiter::new("R3");
        assert!(limiter.log(&"one"));
        assert!(!limiter.log(&"two"));
    }

    // ---- O24: error equality ----

    #[test]
    fn io_errors_compare_by_kind_and_message() {
        let a = PanhandleError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "a"));
        let a2 = PanhandleError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "a"));
        let b = PanhandleError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "b"));
        let c = PanhandleError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "a",
        ));
        assert_eq!(a, a2);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }
}
