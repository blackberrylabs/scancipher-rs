// Copies index.html into dist with dist-relative asset paths, so
// the committed ui/dist bundle is entirely self-contained and the
// CI needs no npm (the only authorized network egress of CI jobs
// stays the RustSec advisory database).
import { copyFileSync, readFileSync, writeFileSync } from "node:fs";

const html = readFileSync("index.html", "utf8");
writeFileSync(
  "dist/index.html",
  html
    .replaceAll("dist/app.js", "app.js")
    .replaceAll("dist/app.css", "app.css")
    .replaceAll("dist/icon.png", "icon.png"),
);
copyFileSync("../icons/128x128.png", "dist/icon.png");
console.log("dist/index.html written");
