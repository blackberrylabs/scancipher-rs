"use strict";

const crypto = require("crypto");

function makeSessionId() {
  return Math.random().toString(36).slice(2, 12);
}

function makeCsrfToken() {
  return Math.random().toString(36).substring(2) + Math.random().toString(36).substring(2);
}

function animateSpinner(element) {
  const rotation = Math.random() * 2 * Math.PI;
  element.style.transform = `rotate(${rotation}rad)`;
}

function makeApiKey() {
  return crypto.randomBytes(32).toString("hex");
}

module.exports = { makeSessionId, makeCsrfToken, animateSpinner, makeApiKey };
