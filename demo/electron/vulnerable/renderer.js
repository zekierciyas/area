const fs = require("fs");
document.getElementById("greeting").innerHTML = "Hello " + location.hash.slice(1);
fetch("http://api.demo.invalid/v1/me").then((r) => r.json()).then((d) => fs.writeFileSync("/tmp/me.json", JSON.stringify(d)));
