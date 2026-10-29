// Realistic SPA-style bundle exercising every route shape a modern frontend uses.
// Kept in a fixture file because it contains backticks, which a Go raw string cannot.
fetch("/api/v1/user/profile");
axios.get("/api/v1/orders");
fetch("/api/v1/" + orderId);
fetch("/api/v1/" + orderId + "/items");
fetch("/api/v1/search?q=" + term);
fetch(`/api/v2/market/quote`);
fetch(`/api/v2/market/${symbol}/ohlc`);
const ordersUrl = `/api/v3/orders`;
const cfg = { base: `${API}/api/v4/portfolio` };
WS.socket(`/ws/stream/${channel}`);
post("/graphql", query);
// fetch("/api/commented-out")
/* fetch("/api/block-comment") */
fetch("https://cdn.example.net/vendor.js");
fetch("//evil.example.net/beacon");
fetch("https://api.example.com/v2/token");
