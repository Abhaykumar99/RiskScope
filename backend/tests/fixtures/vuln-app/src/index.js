// SEEDED FIXTURE — deliberately vulnerable patterns (labelled in LABELS.md).
const express = require("express");
const _ = require("lodash");
const minimist = require("minimist");
const crypto = require("crypto");
const { exec } = require("child_process");

const app = express();
app.get("/search", (req, res) => {
  const result = eval(req.query.q); // riskscope.eval
  res.send("<div>" + req.query.name + "</div>"); // (string concat, not innerHTML sink)
  document.getElementById("out").innerHTML = req.query.name; // riskscope.xss-innerhtml
  const hash = crypto.createHash("md5").update(req.query.pw).digest("hex"); // riskscope.weak-crypto
  exec("ls " + req.query.dir); // riskscope.command-injection
  const args = minimist(process.argv.slice(2));
  const merged = _.merge({}, JSON.parse(req.query.cfg || "{}"));
  res.json({ result, hash, merged, args });
});
app.listen(3000);
