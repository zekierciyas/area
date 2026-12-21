// Demo shop front end for the area-logic-review example.
// Logic flaws are here ON PURPOSE so the example has a known answer. Do not copy this code.
// The API is fictional; nothing here talks to a real server.

const API = "/api";

const COUPONS = { WELCOME10: 0.1, SPRING25: 0.25, STAFF100: 1.0 };

let cart = [];
let session = JSON.parse(localStorage.getItem("session") || "null");

function addToCart(product, quantity) {
  cart.push({ id: product.id, name: product.name, price: product.price, quantity: quantity });
  render();
}

function applyCoupon(code) {
  const rate = COUPONS[code.trim().toUpperCase()];
  if (rate === undefined) {
    return 0;
  }
  return rate;
}

function cartTotal(couponCode) {
  let total = 0;
  for (const line of cart) {
    total += line.price * line.quantity;
  }
  const discount = couponCode ? applyCoupon(couponCode) : 0;
  return Math.round(total * (1 - discount) * 100) / 100;
}

async function placeOrder(couponCode) {
  const total = cartTotal(couponCode);
  const items = cart.map((line) => ({ id: line.id, quantity: line.quantity, price: line.price }));
  const response = await fetch(API + "/orders", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + session.token },
    body: JSON.stringify({ items: items, total: total, coupon: couponCode }),
  });
  const order = await response.json();
  location.hash = "#/confirm/" + order.id;
}

async function confirmOrder(orderId) {
  // shown after the payment page; the payment provider redirects back here
  const response = await fetch(API + "/orders/" + orderId + "/confirm", {
    method: "POST",
    headers: { Authorization: "Bearer " + session.token },
  });
  return response.ok;
}

async function requestLoginCode(email) {
  const response = await fetch(API + "/login/code", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: email }),
  });
  const data = await response.json();
  sessionStorage.setItem("pendingCode", data.code);
  sessionStorage.setItem("pendingUser", JSON.stringify(data.user));
}

function verifyLoginCode(entered) {
  if (entered === sessionStorage.getItem("pendingCode")) {
    const user = JSON.parse(sessionStorage.getItem("pendingUser"));
    session = { token: user.token, role: user.role, id: user.id };
    localStorage.setItem("session", JSON.stringify(session));
    return true;
  }
  return false;
}

function showAdminLink() {
  return session && session.role === "admin";
}

async function loadAllUsers() {
  const response = await fetch(API + "/admin/users", {
    headers: { Authorization: "Bearer " + session.token },
  });
  return response.json();
}

async function loadOrder(orderId) {
  const response = await fetch(API + "/orders/" + orderId, {
    headers: { Authorization: "Bearer " + session.token },
  });
  return response.json();
}

function afterLogin() {
  const next = new URLSearchParams(location.search).get("next");
  location.href = next || "/";
}

function render() {
  const admin = document.getElementById("admin-link");
  if (admin) {
    admin.hidden = !showAdminLink();
  }
  const total = document.getElementById("total");
  if (total) {
    total.textContent = cartTotal(document.getElementById("coupon").value).toFixed(2);
  }
}

window.shop = { addToCart, placeOrder, confirmOrder, requestLoginCode, verifyLoginCode, loadAllUsers,
                loadOrder, afterLogin };
