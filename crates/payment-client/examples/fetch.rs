//! cargo run -p ceg-payment-client --example fetch -- http://127.0.0.1:4021/weather
use ceg_payment_client::{DeclaredIntent, FetchRequest, GatewayClient};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args().nth(1).unwrap_or_else(|| "http://127.0.0.1:4021/weather".into());
    let gw = GatewayClient::new(
        &std::env::var("CEG_PAYMENT_GATEWAY_URL").unwrap_or_else(|_| "http://127.0.0.1:8402".into()),
        std::env::var("CEG_PAYMENT_GATEWAY_TOKEN").ok(),
    )?;
    let r = gw.fetch(&FetchRequest {
        url,
        purpose: Some("hourly forecast requested by the user".into()),
        intent: Some(DeclaredIntent { max_amount: Some("50000".into()), ..Default::default() }),
        ..Default::default()
    })?;
    println!("status {} paid {}", r.status, r.paid);
    if let Some(d) = &r.decision {
        println!("decision {:?} {:?}", d.outcome, d.reasons.iter().map(|r| &r.code).collect::<Vec<_>>());
        if let Some(s) = &d.step_up {
            println!("approve at {}", gw.approve_url(&s.id));
        }
    }
    println!("{}", r.text());
    Ok(())
}
