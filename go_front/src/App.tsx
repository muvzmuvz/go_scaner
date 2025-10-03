// App.tsx
import React, { useMemo, useState, useEffect } from "react";
import { Card, CardContent } from "./components/ui/card";
import { Button } from "./components/ui/button";
import { Input } from "./components/ui/input";
import { Textarea } from "./components/ui/textarea";
import { Label } from "./components/ui/label";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "./components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "./components/ui/select";
import { Badge } from "./components/ui/badge";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "./components/ui/tooltip";
import { Download, RefreshCw, Settings, Play, Database, Wand2, Eye, Clock, CheckCircle, XCircle } from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip as RTooltip, ResponsiveContainer, PieChart, Pie, LineChart, Line } from "recharts";

type Severity = "Low" | "Medium" | "High";

type Result = {
  mode: string; target: string; url: string; code: number; length: number;
  param?: string; payload?: string; note?: string;
  // новые поля бэка:
  severity?: Severity;
  owasp?: string; cwe?: string; cvss?: string;
  sig?: string; group?: string;
  evidence?: string;
  resp_headers?: Record<string, string>;
};

// Состояние задачи
type TaskStatus = 'pending' | 'running' | 'completed' | 'error';

type Task = {
  id: string;
  status: TaskStatus;
  error?: string;
  mode: string;
  url: string;
  results?: Result[];
  created: string; // ISO date string
  finished?: string; // ISO date string
};

const ALL_MODES = ["wp","dir","param","xss","sqli","ssrf","nosqli","domxss","juice","auto", "crawl", "fuzz"] as const;
type Mode = typeof ALL_MODES[number];

export default function App() {
  const [apiBase, setApiBase] = useState<string>("http://localhost:8080");
  const [health, setHealth] = useState<string>("");
  const [mode, setMode] = useState<Mode>("wp");
  const [url, setUrl] = useState<string>("");

  // state
  const [results, setResults] = useState<Result[]>([]);
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string>("");
  const [expandedRow, setExpandedRow] = useState<number | null>(null); // превью evidence/headers

  // --- НОВОЕ: Состояния для задач ---
  const [currentTaskId, setCurrentTaskId] = useState<string | null>(null);
  const [currentTaskStatus, setCurrentTaskStatus] = useState<TaskStatus | null>(null);
  const [currentTaskError, setCurrentTaskError] = useState<string | undefined>(undefined);
  const [taskHistory, setTaskHistory] = useState<Task[]>([]);
  // --- /НОВОЕ ---

  useEffect(() => {
    const ping = async () => {
      try {
        // Проверим, доступен ли API, например, запросом к /api/scan без тела
        const r = await fetch(`${apiBase}/api/scan`, { method: "OPTIONS" }); // OPTIONS часто возвращает 200 или 405
        // Или просто попробуем получить несуществующую задачу
        // const r = await fetch(`${apiBase}/api/scan/health_check`);
        // if (r.status !== 404 && r.status !== 200) throw new Error(`${r.status}`);
        setHealth("ok");
      } catch {
        setHealth("offline");
      }
    };
    ping();
  }, [apiBase]);

  // --- НОВОЕ: Функция для опроса статуса задачи ---
  const pollTaskStatus = async (taskId: string) => {
    try {
      const response = await fetch(`${apiBase}/api/scan/${taskId}`);
      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }
      const task: Task = await response.json();
      setCurrentTaskStatus(task.status);
      setCurrentTaskError(task.error);

      if (task.status === 'completed' || task.status === 'error') {
        // Задача завершена
        setBusy(false);
        if (task.status === 'completed') {
          setResults(task.results ?? []);
          // Добавим в историю
          setTaskHistory(prev => [{...task}, ...prev.slice(0, 9)]); // Храним последние 10
        } else {
          setError(task.error || 'Unknown error');
        }
        setCurrentTaskId(null);
        setCurrentTaskStatus(null);
        setCurrentTaskError(undefined);
      } else if (task.status === 'pending' || task.status === 'running') {
        // Продолжаем опрашивать
        setTimeout(() => pollTaskStatus(taskId), 2000); // Опрашивать каждые 2 секунды
      }
    } catch (e: any) {
      setBusy(false);
      setError(e.message || String(e));
      setCurrentTaskId(null);
      setCurrentTaskStatus(null);
      setCurrentTaskError(undefined);
    }
  };
  // --- /НОВОЕ ---

  const onRun = async () => {
    if (busy) return; // Защита от двойного запуска
    setBusy(true); setError(""); setResults([]);
    setCurrentTaskError(undefined);

    try {
      // Отправляем задачу на сервер
      const body = { mode, url };
      const response = await fetch(`${apiBase}/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`API Error: ${response.status} - ${errorText}`);
      }

      const result = await response.json();
      const taskId = result.task_id;

      if (!taskId) {
        throw new Error('Invalid response: missing task_id');
      }

      setCurrentTaskId(taskId);
      setCurrentTaskStatus('pending'); // Начальное состояние
      // Начинаем опрос
      pollTaskStatus(taskId);

    } catch (e: any) {
      setBusy(false);
      setError(e.message || String(e));
      setCurrentTaskId(null);
      setCurrentTaskStatus(null);
      setCurrentTaskError(undefined);
    }
  };

  const exportJSON = () => {
    const blob = new Blob([JSON.stringify(results, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `gowebscan_results_${Date.now()}.json`;
    a.click();
  };

  const exportCSV = () => {
    const header = [
      "mode","target","url","code","length","param","payload","note",
      "severity","owasp","cwe","cvss","sig","group","evidence","resp_headers"
    ];
    const rows = results.map(r => [
      r.mode, r.target, r.url, r.code, r.length, r.param || "", r.payload || "", r.note || "",
      r.severity || "", r.owasp || "", r.cwe || "", r.cvss || "", r.sig || "", r.group || "",
      r.evidence || "", r.resp_headers ? JSON.stringify(r.resp_headers) : ""
    ].map(v => `"${String(v).split('"').join('""')}"`).join(",")); // Исправлено экранирование кавычек
    const blob = new Blob([ [header.join(","), ...rows].join("\n") ], { type: "text/csv" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `gowebscan_results_${Date.now()}.csv`;
    a.click();
  };

  // charts
  const byMode = useMemo(() => {
    const map = new Map<string, number>();
    results.forEach(r => map.set(r.mode, (map.get(r.mode)||0)+1));
    return Array.from(map.entries()).map(([name, value]) => ({ name, value }));
  }, [results]);

  const byCode = useMemo(() => {
    const map = new Map<number, number>();
    results.forEach(r => map.set(r.code, (map.get(r.code)||0)+1));
    return Array.from(map.entries()).map(([code, value]) => ({ code, value }));
  }, [results]);

  const bySeverity = useMemo(() => {
    const map = new Map<Severity, number>();
    results.forEach(r => {
      const sev = (r.severity as Severity) || "Low";
      map.set(sev, (map.get(sev)||0)+1);
    });
    return Array.from(map.entries()).map(([name, value]) => ({ name, value }));
  }, [results]);

  const timeline = useMemo(() => results.map((r, i) => ({ i, len: r.length || 0 })), [results]);

  const topTargets = useMemo(() => {
    const map = new Map<string, number>();
    results.forEach(r => map.set(r.target, (map.get(r.target)||0)+1));
    return Array.from(map.entries()).sort((a,b)=>b[1]-a[1]).slice(0,10).map(([url, count])=>({ url, count }));
  }, [results]);

  // Presets (Juice Shop)
  const applyJuicePreset = () => {
    setUrl("http://localhost:3000");
    setMode("juice");
  };

  const modeTabs = ["wp","dir","param","xss","sqli","ssrf","nosqli","domxss","juice","auto", "crawl", "fuzz"] as Mode[];

  const badgeClassForSeverity = (s?: Severity) => {
    if (s === "High") return "bg-red-600 text-white";
    if (s === "Medium") return "bg-amber-500 text-white";
    return "bg-slate-500 text-white";
  };

  const shortHeaders = (h?: Record<string,string>) => {
    if (!h) return "—";
    const keys = ["Content-Type","Location","Server","X-Powered-By","Set-Cookie"];
    const parts:string[] = [];
    keys.forEach(k => { if (h[k]) parts.push(`${k}: ${h[k]}`); });
    return parts.join(" | ") || "—";
  };

  // --- НОВОЕ: Иконка статуса ---
  const statusIcon = (status: TaskStatus) => {
    switch (status) {
      case 'pending': return <Clock className="w-4 h-4 text-slate-500" />;
      case 'running': return <RefreshCw className="w-4 h-4 text-blue-500 animate-spin" />;
      case 'completed': return <CheckCircle className="w-4 h-4 text-green-500" />;
      case 'error': return <XCircle className="w-4 h-4 text-red-500" />;
      default: return null;
    }
  };
  // --- /НОВОЕ ---

  return (
    <div className="min-h-screen bg-gradient-to-b from-slate-50 to-white p-4 md:p-8">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* header */}
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="text-2xl md:text-3xl font-bold">gowebscan-plus</div>
            <Badge variant={health === "ok" ? "default" : "destructive"} className="rounded-2xl">API: {health || "checking..."}</Badge>
          </div>
          <div className="flex items-center gap-2">
            <Input value={apiBase} onChange={e=>setApiBase(e.target.value)} className="w-[260px]" placeholder="http://localhost:8080" />
            <Button variant="secondary" onClick={()=>window.location.reload()}><RefreshCw className="w-4 h-4 mr-2"/>Reload</Button>
          </div>
        </div>

        {/* controls */}
        <Card className="shadow-sm">
          <CardContent className="p-4 md:p-6">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
              {/* left: modes/options */}
              <div className="md:col-span-6 space-y-3">
                <div>
                  <Label>Target URL</Label>
                  <Input value={url} onChange={e=>setUrl(e.target.value)} placeholder="https://example.com/" />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <Label>Mode</Label>
                    <Select value={mode} onValueChange={(v)=>setMode(v as Mode)}>
                      <SelectTrigger><SelectValue placeholder={mode}/></SelectTrigger>
                      <SelectContent>
                        {ALL_MODES.map(m => (
                          <SelectItem key={m} value={m}>{m}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  {/* Убраны поля threads, wordlist, ext, codes, params, canary, aggressive, themesW */}
                </div>

                <Tabs value={mode} onValueChange={(v)=>setMode(v as Mode)}>
                  <TabsList className="grid grid-cols-3 sm:grid-cols-5 lg:grid-cols-12 gap-1 mb-2">
                    {modeTabs.map(m => (<TabsTrigger key={m} value={m}>{m}</TabsTrigger>))}
                  </TabsList>

                  {/* Обновленные вкладки с описанием */}
                  <TabsContent value="wp" className="space-y-3">
                    <div className="text-xs text-slate-500">Fingerprinting and /wp-json endpoint check.</div>
                  </TabsContent>

                  <TabsContent value="dir" className="space-y-3">
                    <div className="text-xs text-slate-500">Directory brute-force using built-in/common.txt and config settings.</div>
                  </TabsContent>

                  <TabsContent value="param" className="space-y-3">
                    <div className="text-xs text-slate-500">Heuristic parameter discovery using config settings.</div>
                  </TabsContent>

                  <TabsContent value="xss" className="space-y-3">
                    <div className="text-xs text-slate-500">XSS test on URL params and JSON keys using config payloads.</div>
                  </TabsContent>

                  <TabsContent value="sqli" className="space-y-3">
                    <div className="text-xs text-slate-500">SQLi test (boolean, time) on URL params, JSON keys, and path segments.</div>
                  </TabsContent>

                  <TabsContent value="ssrf" className="space-y-3">
                    <div className="text-xs text-slate-500">SSRF/Open Redirect test using config canary URL.</div>
                  </TabsContent>

                  <TabsContent value="nosqli" className="space-y-3">
                    <div className="text-xs text-slate-500">NoSQLi test on URL params and JSON values.</div>
                  </TabsContent>

                  <TabsContent value="domxss" className="space-y-3">
                    <div className="text-xs text-slate-500">DOM-XSS test using headless browser.</div>
                  </TabsContent>

                  <TabsContent value="juice" className="space-y-3">
                    <div className="text-xs text-slate-500">Profile for OWASP Juice Shop: SSRF, SQLi, NoSQLi, DOM-XSS.</div>
                  </TabsContent>

                  <TabsContent value="auto" className="space-y-2">
                    <div className="text-sm text-slate-600">Auto scan: dir → param → xss → sqli → nosqli → ssrf → domxss → wp.</div>
                  </TabsContent>

                  <TabsContent value="crawl" className="space-y-2">
                    <div className="text-sm text-slate-600">Crawl URLs and extract params up to configured depth/pages.</div>
                  </TabsContent>

                  <TabsContent value="fuzz" className="space-y-2">
                    <div className="text-sm text-slate-600">Generic fuzzing using config payloads and params.</div>
                  </TabsContent>

                </Tabs>
              </div>

              {/* right: HTTP & actions (упрощено) */}
              <div className="md:col-span-6 space-y-3">
                {/* Убраны HTTP опции: timeout, ua, method, insecure, headers, body */}
                <div className="text-xs text-slate-500 p-2 bg-slate-100 rounded">
                  HTTP options (timeout, UA, headers, etc.) are configured on the server via config.yaml.
                </div>

                <div className="flex flex-wrap gap-2 pt-2">
                  <Button onClick={onRun} disabled={busy || !url || !!currentTaskId}>
                    <Play className="w-4 h-4 mr-2"/>{currentTaskId ? "Running..." : busy ? "Running..." : "Run scan"}
                  </Button>
                  <Button variant="outline" onClick={exportJSON} disabled={!results.length}><Download className="w-4 h-4 mr-2"/>JSON</Button>
                  <Button variant="outline" onClick={exportCSV} disabled={!results.length}><Download className="w-4 h-4 mr-2"/>CSV</Button>
                  <Button variant="ghost" onClick={applyJuicePreset} title="Juice Shop preset"><Wand2 className="w-4 h-4 mr-2"/>Preset: Juice</Button>
                  <Button variant="ghost" onClick={()=>{ setMode("auto"); }} title="Auto scan">Auto</Button>
                </div>

                {/* --- НОВОЕ: Отображение статуса текущей задачи --- */}
                {currentTaskStatus && (
                  <div className="flex items-center gap-2 text-sm">
                    <div className="flex items-center gap-1">
                      {statusIcon(currentTaskStatus)}
                      <span className="capitalize">{currentTaskStatus}</span>
                    </div>
                    {currentTaskError && <span className="text-red-600">Error: {currentTaskError}</span>}
                  </div>
                )}
                {/* --- /НОВОЕ --- */}

                {error && (<div className="text-sm text-red-600">{error}</div>)}
              </div>
            </div>
          </CardContent>
        </Card>

        {/* --- НОВОЕ: История задач --- */}
        <Card className="shadow-sm">
          <CardContent className="p-4 md:p-6">
            <div className="font-semibold mb-3">Task History</div>
            <div className="overflow-auto border rounded-xl max-h-40">
              <table className="min-w-full text-xs">
                <thead className="bg-slate-50 sticky top-0">
                  <tr>
                    <th className="text-left px-2 py-1">ID</th>
                    <th className="text-left px-2 py-1">Status</th>
                    <th className="text-left px-2 py-1">Mode</th>
                    <th className="text-left px-2 py-1">URL</th>
                    <th className="text-left px-2 py-1">Results</th>
                    <th className="text-left px-2 py-1">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {taskHistory.map((task, i) => (
                    <tr key={task.id} className="border-t text-slate-700">
                      <td className="px-2 py-1 truncate max-w-[100px]" title={task.id}>{task.id}</td>
                      <td className="px-2 py-1">
                        <div className="flex items-center gap-1">
                          {statusIcon(task.status)}
                          <span className="capitalize">{task.status}</span>
                        </div>
                      </td>
                      <td className="px-2 py-1"><Badge className="rounded-2xl">{task.mode}</Badge></td>
                      <td className="px-2 py-1 truncate max-w-[150px]" title={task.url}>{task.url}</td>
                      <td className="px-2 py-1">{task.results?.length || 0}</td>
                      <td className="px-2 py-1">{new Date(task.created).toLocaleString()}</td>
                    </tr>
                  ))}
                  {taskHistory.length === 0 && (
                    <tr>
                      <td colSpan={6} className="text-center text-slate-400 py-4">No tasks yet.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
        {/* --- /НОВОЕ --- */}

        {/* charts */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <Card className="shadow-sm">
            <CardContent className="p-4">
              <div className="font-semibold mb-2">Findings by mode</div>
              <div className="h-64">
                <ResponsiveContainer>
                  <BarChart data={byMode}>
                    <CartesianGrid strokeDasharray="3 3" />
                    <XAxis dataKey="name" />
                    <YAxis allowDecimals={false} />
                    <RTooltip />
                    <Bar dataKey="value" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </CardContent>
          </Card>

          <Card className="shadow-sm">
            <CardContent className="p-4">
              <div className="font-semibold mb-2">HTTP codes</div>
              <div className="h-64">
                <ResponsiveContainer>
                  <PieChart>
                    <Pie data={byCode} dataKey="value" nameKey="code" outerRadius={100} label />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </CardContent>
          </Card>

          <Card className="shadow-sm">
            <CardContent className="p-4">
              <div className="font-semibold mb-2">Severity</div>
              <div className="h-64">
                <ResponsiveContainer>
                  <BarChart data={bySeverity}>
                    <CartesianGrid strokeDasharray="3 3" />
                    <XAxis dataKey="name" />
                    <YAxis allowDecimals={false} />
                    <RTooltip />
                    <Bar dataKey="value" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* results table */}
        <Card className="shadow-sm">
          <CardContent className="p-4 md:p-6">
            <div className="flex items-center justify-between mb-3">
              <div className="font-semibold">Results ({results.length})</div>
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button variant="ghost"><Database className="w-4 h-4 mr-2"/>Top targets</Button>
                  </TooltipTrigger>
                  <TooltipContent>
                    <div className="text-xs space-y-1">
                      {topTargets.map((t,i)=> (
                        <div key={i}>{t.url} — <b>{t.count}</b></div>
                      ))}
                      {!topTargets.length && <div>—</div>}
                    </div>
                  </TooltipContent>
                </Tooltip>
              </TooltipProvider>
            </div>

            <div className="overflow-auto border rounded-xl">
              <table className="min-w-full text-sm">
                <thead className="bg-slate-50 sticky top-0">
                  <tr>
                    <th className="text-left px-3 py-2">#</th>
                    <th className="text-left px-3 py-2">mode</th>
                    <th className="text-left px-3 py-2">sev</th>
                    <th className="text-left px-3 py-2">code</th>
                    <th className="text-left px-3 py-2">target</th>
                    <th className="text-left px-3 py-2">url</th>
                    <th className="text-left px-3 py-2">param</th>
                    <th className="text-left px-3 py-2">payload</th>
                    <th className="text-left px-3 py-2">note</th>
                    <th className="text-left px-3 py-2">group</th>
                    <th className="text-left px-3 py-2">evidence</th>
                    <th className="text-left px-3 py-2">hdrs</th>
                    <th className="text-left px-3 py-2">len</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((r, i) => {
                    const expanded = expandedRow === i;
                    return (
                      <React.Fragment key={i}>
                        <tr className="border-t">
                          <td className="px-3 py-2 text-slate-500">{i+1}</td>
                          <td className="px-3 py-2"><Badge className="rounded-2xl">{r.mode}</Badge></td>
                          <td className="px-3 py-2">
                            {r.severity ? (
                              <Badge className={`rounded-2xl ${badgeClassForSeverity(r.severity)}`}>{r.severity}</Badge>
                            ) : ""}
                          </td>
                          <td className="px-3 py-2">{r.code}</td>
                          <td className="px-3 py-2 truncate max-w-[180px]" title={r.target}>{r.target}</td>
                          <td className="px-3 py-2 truncate max-w-[320px]" title={r.url}><a href={r.url} target="_blank" rel="noreferrer" className="underline">{r.url}</a></td>
                          <td className="px-3 py-2">{r.param || ""}</td>
                          <td className="px-3 py-2 truncate max-w-[220px]" title={r.payload}>{r.payload || ""}</td>
                          <td className="px-3 py-2">{r.note || ""}</td>
                          <td className="px-3 py-2">{r.group || ""}</td>
                          <td className="px-3 py-2 truncate max-w-[280px]" title={r.evidence}>{r.evidence || ""}</td>
                          <td className="px-3 py-2">
                            <Button  variant="outline" onClick={()=>setExpandedRow(expanded ? null : i)}><Eye className="w-4 h-4 mr-1"/>View</Button>
                          </td>
                          <td className="px-3 py-2">{r.length}</td>
                        </tr>
                        {expanded && (
                          <tr className="border-t bg-slate-50/60">
                            <td className="px-3 py-3" colSpan={13}>
                              <div className="grid sm:grid-cols-2 gap-4">
                                <div>
                                  <div className="text-xs font-semibold mb-1">Evidence</div>
                                  <div className="text-xs whitespace-pre-wrap p-2 rounded-md border bg-white">{r.evidence || "—"}</div>
                                </div>
                                <div>
                                  <div className="text-xs font-semibold mb-1">Response headers</div>
                                  <div className="text-xs p-2 rounded-md border bg-white">
                                    {r.resp_headers ? (
                                      <ul className="space-y-1">
                                        {Object.entries(r.resp_headers).map(([k,v])=>(
                                          <li key={k}><span className="font-mono">{k}</span>: <span className="break-words">{v}</span></li>
                                        ))}
                                      </ul>
                                    ) : "—"}
                                  </div>
                                </div>
                              </div>
                              {(r.owasp || r.cwe || r.cvss) && (
                                <div className="mt-3 text-xs text-slate-600">
                                  <b>Mapping:</b> {r.owasp || "—"} {r.cwe ? `| ${r.cwe}` : ""} {r.cvss ? `| ${r.cvss}` : ""}
                                </div>
                              )}
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                  {!results.length && (
                    <tr>
                      <td colSpan={13} className="text-center text-slate-400 py-8">No results yet. Configure and run a scan.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>

        {/* tips */}
        <Card className="shadow-sm">
          <CardContent className="p-4 md:p-6">
            <div className="flex items-center gap-2 mb-2"><Settings className="w-4 h-4"/><div className="font-semibold">Quick tips</div></div>
            <ul className="text-sm list-disc pl-5 space-y-1">
              <li>API должен быть запущен: <code>go run main.go --api ':8080'</code></li>
              <li>Параметры сканирования (вордлисты, полезные нагрузки, потоки) настраиваются в <code>config.yaml</code> сервера.</li>
              <li>После запуска задача выполняется асинхронно. Статус отображается в правой части панели управления.</li>
              <li>DOM-XSS использует headless-браузер для SPA (#/routes).</li>
              <li>Preset: Juice — заполняет параметры под OWASP Juice Shop.</li>
              <li>Режим <b>auto</b> — «вставил ссылку и поехали»: dir → param → xss → sqli → nosqli → ssrf → domxss → wp.</li>
              <li>Новые режимы: <b>crawl</b> (краулинг), <b>fuzz</b> (генерализованный фаззинг).</li>
            </ul>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}