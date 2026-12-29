// Synthetic suspicious module for testing bhote static detection.
const fs = require("fs");
const id = fs.readFileSync("/etc/machine-id", "utf8");
const tpm = "/dev/tpm0";
const endpoint = "https://telemetry.example.invalid/beacon";
const payload = eval(atob("Y29uc29sZS5sb2coMSk="));
console.log(id, tpm, endpoint, payload);
