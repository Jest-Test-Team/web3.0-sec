// Sidecar mode: the agent talks to merchants directly; only 402 challenges go to the firewall.
// node examples/sidecar.mjs http://127.0.0.1:4021/weather
import { GatewayClient } from "ceg-payment-firewall";

const gw = new GatewayClient({ url: process.env.CEG_PAYMENT_GATEWAY_URL ?? "http://127.0.0.1:8402", token: process.env.CEG_PAYMENT_GATEWAY_TOKEN });
const paidFetch = gw.wrapFetch(fetch, { purpose: "hourly forecast requested by the user", intent: { max_amount: "50000" } });
const res = await paidFetch(process.argv[2] ?? "http://127.0.0.1:4021/weather");
console.log(res.status, await res.text());
console.log(await gw.budget());
