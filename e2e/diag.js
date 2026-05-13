// Attaches console + pageerror listeners to a page so JS failures surface as
// test output rather than disappearing into the void. Use in every spec.
export function attachDiagnostics(page, label = "page") {
  page.on("console", (msg) => {
    const t = msg.type();
    if (t === "error" || t === "warning") {
      console.log(`[${label}/${t}]`, msg.text());
    }
  });
  page.on("pageerror", (err) => {
    console.log(`[${label}/pageerror]`, err.message);
  });
  page.on("requestfailed", (req) => {
    console.log(`[${label}/requestfailed]`, req.url(), req.failure()?.errorText);
  });
}
