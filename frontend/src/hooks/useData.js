import { useEffect, useEffectEvent, useState } from "react";

export default function useData(loader, key = "default") {
  const [result, setResult] = useState({ key: null, data: null, error: null });
  const load = useEffectEvent(() => loader());

  useEffect(() => {
    let active = true;
    load()
      .then((data) => active && setResult({ key, data, error: null }))
      .catch((e) => active && setResult({ key, data: null, error: e.message }));
    return () => {
      active = false;
    };
  }, [key]);

  const loading = result.key !== key;
  return { data: loading ? null : result.data, error: loading ? null : result.error, loading };
}
