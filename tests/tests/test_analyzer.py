from analyzer import detect_alerts, parse_ssh_logs


def test_detects_brute_force_compromise_and_spraying():
    lines = [
        "2026-12-22T08:10:01Z web-01 sshd[1011]: Accepted publickey for deploy from 192.0.2.15 port 50122 ssh2",
        "2026-12-22T08:12:05Z web-01 sshd[1020]: Failed password for invalid user admin from 203.0.113.45 port 44101 ssh2",
        "2026-12-22T08:12:12Z web-01 sshd[1021]: Failed password for invalid user admin from 203.0.113.45 port 44102 ssh2",
        "2026-12-22T08:12:19Z web-01 sshd[1022]: Failed password for root from 203.0.113.45 port 44103 ssh2",
        "2026-12-22T08:12:25Z web-01 sshd[1023]: Failed password for root from 203.0.113.45 port 44104 ssh2",
        "2026-12-22T08:12:31Z web-01 sshd[1024]: Failed password for root from 203.0.113.45 port 44105 ssh2",
        "2026-12-22T08:12:40Z web-01 sshd[1025]: Accepted password for root from 203.0.113.45 port 44106 ssh2",
        "2026-12-22T08:15:02Z web-01 sshd[1030]: Failed password for invalid user alice from 198.51.100.22 port 55201 ssh2",
        "2026-12-22T08:15:18Z web-01 sshd[1031]: Failed password for invalid user bob from 198.51.100.22 port 55202 ssh2",
        "2026-12-22T08:15:35Z web-01 sshd[1032]: Failed password for invalid user support from 198.51.100.22 port 55203 ssh2",
        "2026-12-22T08:22:00Z web-01 sshd[1050]: Failed password for root from 999.999.999.999 port 12345 ssh2",
        "2026-12-22T08:25:00Z web-01 sshd[1060]: Failed password for root from 2001:db8::10 port 40001 ssh2",
    ]
    events = parse_ssh_logs(lines, default_year=2026)
    assert len(events) == 11  # malformed IP skipped, IPv6 parsed

    alerts = detect_alerts(events)
    assert [a["rule"] for a in alerts] == [
        "SSH_BRUTE_FORCE",
        "POST_BRUTE_FORCE_SUCCESS",
        "SSH_PASSWORD_SPRAYING",
    ]


def test_slow_failures_outside_window_do_not_alert():
    lines = [
        f"2026-12-22T09:0{i}:00Z web-01 sshd[200{i}]: Failed password for root from 203.0.113.9 port 4000{i} ssh2"
        for i in range(6)
    ]
    assert detect_alerts(parse_ssh_logs(lines)) == []


def test_single_user_brute_force_does_not_trigger_spraying():
    lines = [
        f"2026-12-22T10:00:0{i}Z web-01 sshd[300{i}]: Failed password for root from 203.0.113.7 port 5000{i} ssh2"
        for i in range(5)
    ]
    alerts = detect_alerts(parse_ssh_logs(lines))
    assert [a["rule"] for a in alerts] == ["SSH_BRUTE_FORCE"]