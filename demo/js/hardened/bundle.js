// Hardened reference (JavaScript bundle): the same features done carefully. The build renames the N_ names the
// way an obfuscator would, minifies the file and ships no source map.
"use strict";

const N_API = "https://api.demo.invalid/v1";

class N_Session {
  constructor(N_user) {
    this.N_user = N_user;
  }

  async N_login(N_password) {
    const N_resp = await fetch(N_API + "/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user: this.N_user, password: N_password }),
      credentials: "same-origin",
    });
    return N_resp.json();
  }

  async N_profile(N_id) {
    const N_resp = await fetch(N_API + "/profile/" + encodeURIComponent(N_id), { credentials: "same-origin" });
    return N_resp.json();
  }

  N_greet(N_name) {
    document.getElementById("greeting").textContent = "Welcome back, " + N_name;
  }
}

function N_report(N_orders, N_currency) {
  let N_total = 0;
  for (const N_o of N_orders) {
    N_total += N_o.quantity * N_o.unitPrice;
  }
  return { total: N_total, currency: N_currency, count: N_orders.length };
}

function N_money(N_amount, N_currency) {
  return N_amount.toFixed(2) + " " + N_currency;
}

module.exports = { N_Session, N_report, N_money };
