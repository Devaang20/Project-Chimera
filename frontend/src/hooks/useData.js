import { useEffect, useEffectEvent, useState } from "react";

export default function useData(loader, key = "default", pollMs = 0) {
  const [result, setResult] = useState({ key: null, data: null, error: null });
  const load = useEffectEvent(() => loader());

  useEffect(() => {
    let active = true;
    function refresh() {
      load()
        .then((data) => active && setResult({ key, data, error: null }))
        .catch((e) => active && setResult({ key, data: null, error: e.message }));
    }
    refresh();
    const interval = pollMs > 0 ? window.setInterval(refresh, pollMs) : null;
    return () => {
      active = false;
      if (interval !== null) window.clearInterval(interval);
    };
  }, [key, pollMs]);

  const loading = result.key !== key;
  return { data: loading ? null : result.data, error: loading ? null : result.error, loading };
}
