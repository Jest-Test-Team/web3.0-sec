use ceg_payment_client::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

#[test]
fn transaction_id_matches_go_gateway() {
    assert_eq!(
        transaction_id(
            "eip155:84532",
            "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
            "0xE18537dde53124d77dc9311a7dead4a12a7d8480",
            "10000",
            "https://api.example/report?a=1&b=<2>"
        ),
        "tBHk-UYAzBIeA7P7QB6DdODC1aCI7xTrvuTQSErz5Is"
    );
}

#[test]
fn refuses_plain_http_off_loopback() {
    assert!(GatewayClient::new("http://gateway.example:8402", None).is_err());
    assert!(GatewayClient::new("http://localhost.evil.example", None).is_err());
    assert!(GatewayClient::new("http://127.0.0.1:8402", None).is_ok());
    assert!(GatewayClient::new("http://[::1]:8402/", None).is_ok());
    assert!(GatewayClient::new("https://gateway.example", None).is_ok());
}

type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

/// One-request-per-connection fake gateway.
fn fake(responses: Vec<(u16, &'static str)>) -> (String, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", l.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for (status, body) in responses {
            let (mut c, _) = l.accept().unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let (mut len, mut auth) = (0usize, String::new());
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h.trim().is_empty() {
                    break;
                }
                let (k, v) = h.split_once(':').unwrap();
                match k.to_ascii_lowercase().as_str() {
                    "content-length" => len = v.trim().parse().unwrap(),
                    "authorization" => auth = v.trim().to_string(),
                    _ => {}
                }
            }
            let mut b = vec![0; len];
            r.read_exact(&mut b).unwrap();
            s2.lock().unwrap().push((line.trim().to_string(), auth, String::from_utf8(b).unwrap()));
            write!(c, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    (addr, seen)
}

#[test]
fn fetch_evaluate_settle_and_errors() {
    let (url, seen) = fake(vec![
        (
            200,
            r#"{"status":200,"header":{"Content-Type":["application/json"]},"body":"eyJvayI6dHJ1ZX0=","paid":true,"decision":{"outcome":"approved","agent":"bot","payment_id":"p1"}}"#,
        ),
        (
            403,
            r#"{"outcome":"denied","agent":"bot","reasons":[{"code":"PAYEE_SANCTIONED","severity":"deny","source":"kyt","message":"x"}]}"#,
        ),
        (200, r#"{"payment_id":"p1","status":"settled"}"#),
        (401, r#"{"error":"unauthorized","message":"agent bearer token required"}"#),
    ]);
    let gw = GatewayClient::new(&url, Some("tok".into())).unwrap();
    let r = gw
        .fetch(&FetchRequest {
            url: "https://m.example/w".into(),
            purpose: Some("forecast".into()),
            intent: Some(DeclaredIntent { max_amount: Some("50000".into()), ..Default::default() }),
            body: Some(b"hi".to_vec()),
            ..Default::default()
        })
        .unwrap();
    assert!(r.paid);
    assert_eq!(r.text(), r#"{"ok":true}"#);
    assert_eq!(r.decision.unwrap().outcome, Outcome::Approved);
    let d = gw
        .evaluate(&EvaluateRequest {
            url: "https://m.example/w".into(),
            payment_required: Some("e30=".into()),
            dry_run: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(d.outcome, Outcome::Denied);
    assert!(d.has_reason("PAYEE_SANCTIONED"));
    assert_eq!(gw.settle("p1", 200, Some("cmVzcA==")).unwrap(), "settled");
    match gw.budget() {
        Err(Error::Gateway { status: 401, code, .. }) => assert_eq!(code, "unauthorized"),
        other => panic!("{other:?}"),
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].0, "POST /v1/fetch HTTP/1.1");
    assert_eq!(seen[0].1, "Bearer tok");
    let body: serde_json::Value = serde_json::from_str(&seen[0].2).unwrap();
    assert_eq!(body["body"], "aGk=");
    assert_eq!(body["intent"], serde_json::json!({"max_amount": "50000"}));
    assert!(body.get("mandate").is_none());
    let ev: serde_json::Value = serde_json::from_str(&seen[1].2).unwrap();
    assert_eq!(ev["dry_run"], true);
    assert_eq!(seen[3].0, "GET /v1/budget HTTP/1.1");
    assert_eq!(gw.approve_url("a/b"), format!("{url}/approve/a%2Fb"));
}

#[test]
fn decodes_headers() {
    assert_eq!(decode_header("eyJhIjoxfQ==").unwrap()["a"], 1);
}
