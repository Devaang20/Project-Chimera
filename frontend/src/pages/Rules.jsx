import { useState } from "react";
import RuleEditor from "../components/RuleEditor.jsx";
import { backtestRule, createRule, getRules, validateRule } from "../api/client.js";
import useData from "../hooks/useData.js";

export default function Rules() {
  const [reloadKey, setReloadKey] = useState(0);
  const [source, setSource] = useState("");
  const [validation, setValidation] = useState(null);
  const [backtest, setBacktest] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const { data, error: loadError } = useData(getRules, `getRules:${reloadKey}`);
  const rules = data || [];

  async function run(action) {
    setBusy(true);
    setError("");
    try {
      if (action === "validate") {
        setBacktest(null);
        setValidation(await validateRule(source));
      } else if (action === "backtest") {
        setBacktest(await backtestRule(source));
      } else {
        await createRule(source, true);
        setValidation({ ok: true });
        setReloadKey((key) => key + 1);
      }
    } catch (actionError) {
      setError(actionError.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <h1>Rules</h1>
      {loadError && <p className="error" role="alert">{loadError}</p>}
      <div className="grid-2">
        <section className="card">
          <h2>Rule library</h2>
          {rules.length === 0 && <p className="muted">No rules are available.</p>}
          <ul className="list">
            {rules.map((rule) => (
              <li key={`${rule.name}@${rule.version}`}>
                <button className="link-button" onClick={() => {
                  setSource(rule.source_dsl || "");
                  setValidation(null);
                  setBacktest(null);
                }}>
                  {rule.name}@v{rule.version}
                </button>
                <span className="tag">{rule.active || rule.is_active ? "active" : "inactive"}</span>
              </li>
            ))}
          </ul>
        </section>
        <div>
          <RuleEditor
            source={source}
            onChange={(value) => {
              setSource(value);
              setValidation(null);
            }}
            onValidate={() => run("validate")}
            onBacktest={() => run("backtest")}
            onSave={() => run("save")}
            validation={validation}
            backtest={backtest}
            busy={busy}
          />
          {error && <p className="error" role="alert">{error}</p>}
        </div>
      </div>
    </div>
  );
}
