// VULNERABLE demo (JavaScript bundle): readable names, a source map next to it, a secret file, plain http
// endpoints. Every secret is fake.
"use strict";

const API_BASE = "http://api.demo.invalid/v1";
const AWS_ACCESS_KEY = "AKIA" + "DEMO0FAKE1KEY2XY";
const SESSION_TOKEN = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJkZW1vIiwiYWRtaW4iOnRydWV9.c2lnbmF0dXJl";

class CustomerSession {
  constructor(userName, password) {
    this.userName = userName;
    this.password = password;
    this.token = SESSION_TOKEN;
  }

  async login() {
    const response = await fetch(API_BASE + "/login?user=" + this.userName + "&password=" + this.password);
    const payload = await response.json();
    localStorage.setItem("authToken", payload.token);
    return payload;
  }

  async loadProfile(profileId) {
    const response = await fetch("http://api.demo.invalid/v1/profile/" + profileId, {
      headers: { Authorization: "Bearer " + this.token },
    });
    return response.json();
  }

  renderGreeting(displayName) {
    document.getElementById("greeting").innerHTML = "Welcome back, " + displayName;
  }

  isPremiumUser(profile) {
    return profile.tier === "premium" || localStorage.getItem("premium") === "true";
  }
}

function buildReport(orders, currency) {
  let total = 0;
  for (const order of orders) {
    total += order.quantity * order.unitPrice;
  }
  return { total: total, currency: currency, count: orders.length, generatedAt: Date.now() };
}

function runUserScript(source) {
  return eval(source);
}

function formatMoney(amount, currency) {
  return amount.toFixed(2) + " " + currency;
}

function trackEvent(name, details) {
  navigator.sendBeacon("http://analytics.demo.invalid/collect", JSON.stringify({ name: name, details: details }));
}

module.exports = { CustomerSession, buildReport, runUserScript, formatMoney, trackEvent, AWS_ACCESS_KEY };
