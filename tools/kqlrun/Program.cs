// Execute KQL on recorded events with KustoLoco (MIT), an open KQL engine.
//   kqlrun <schema.json> <events folder> <queries.jsonl {id,kql,events}> <out.jsonl {id,rows,error}>
// `events` is null (use the recordings) or {table: [event, ...]} (use only these).
// Every schema table exists; tables without recordings are empty. Recordings
// are only loaded for tables that the queries mention.
using System.Text.Json;
using System.Text.Json.Nodes;
using KustoLoco.Core;

var schema = JsonDocument.Parse(File.ReadAllText(args[0])).RootElement.GetProperty("tables");
var im = new Dictionary<string, string> {
    ["ASimProcessEvent"] = "_Im_ProcessCreate", ["ASimNetworkSession"] = "_Im_NetworkSession", ["ASimDns"] = "_Im_Dns",
    ["ASimWebSession"] = "_Im_WebSession", ["ASimFileEvent"] = "_Im_FileEvent", ["ASimAuthentication"] = "_Im_Authentication",
    ["ASimRegistryEvent"] = "_Im_RegistryEvent", ["ASimAuditEvent"] = "_Im_AuditEvent" };
var now = DateTime.UtcNow.AddMinutes(-5);
var ctx = new KustoQueryContext();
var used = File.ReadAllText(args[2]);
var decl = schema.EnumerateObject().ToDictionary(t => im.GetValueOrDefault(t.Name, t.Name), t => t.Value);
var empty = new Dictionary<string, ITableSource>();
foreach (var (name, cols) in decl)
{
    empty[name] = Build(name, cols, []);
    var file = Path.Combine(args[1], name + ".jsonl");
    ctx.AddTable(File.Exists(file) && used.Contains(name) && used.Contains("\"events\": null")
        ? Build(name, cols, File.ReadLines(file).Select(l => JsonDocument.Parse(l).RootElement).ToList()) : empty[name]);
}

ITableSource Build(string name, JsonElement cols, List<JsonElement> rows)
{
    var b = TableBuilder.CreateEmpty(name, rows.Count);
    foreach (var c in cols.EnumerateObject())
    {
        var type = c.Value.GetString() switch { "datetime" => typeof(DateTime?), "int" => typeof(int?), "long" => typeof(long?),
            "bool" => typeof(bool?), "real" => typeof(double?), "dynamic" => typeof(JsonNode), _ => typeof(string) };
        object Get(JsonElement r)
        {
            if (type == typeof(DateTime?))
                return c.Name is "TimeGenerated" or "Timestamp" or "EventStartTime" or "EventEndTime"
                    ? r.TryGetProperty("_time", out var at) ? At(at.GetString())
                    : now.AddSeconds(r.TryGetProperty("_age", out var a) ? -a.GetDouble() : 0) : null;
            if (!r.TryGetProperty(c.Name, out var v)) return type == typeof(string) ? "" : null;
            if (type == typeof(string)) return v.ValueKind == JsonValueKind.String ? v.GetString() : v.GetRawText();
            if (type == typeof(int?)) return v.GetInt32();
            if (type == typeof(long?)) return v.GetInt64();
            return null;
        }
        b = b.WithColumn(c.Name, type, rows.Select(Get).ToArray());
    }
    return b.ToTableSource();
}

// The engine reads "...Z" literals its own way, so it also interprets the event time.
DateTime? At(string text) =>
    new KustoQueryContext().RunQuery($"print t=datetime(\"{text}\")").Result.Get(0, 0) is DateTime d ? d.AddSeconds(1) : null;

// A query that brings its own events sees only those, in fresh tables.
KustoQueryContext For(JsonElement q)
{
    if (!q.TryGetProperty("events", out var ev) || ev.ValueKind != JsonValueKind.Object) return ctx;
    var kql = q.GetProperty("kql").GetString();
    var own = ev.EnumerateObject().ToDictionary(t => im.GetValueOrDefault(t.Name, t.Name), t => t.Value.EnumerateArray().ToList());
    var c = new KustoQueryContext();
    foreach (var (name, cols) in decl)
        if (own.TryGetValue(name, out var rows)) c.AddTable(Build(name, cols, rows));
        else if (kql.Contains(name)) c.AddTable(empty[name]);
    return c;
}
using var o = new StreamWriter(args[3]);
foreach (var l in File.ReadLines(args[2]).Where(l => l.Length > 0))
{
    var q = JsonDocument.Parse(l).RootElement;
    int rows = -1; string err = null;
    try
    {
        var run = Task.Run(() => For(q).RunQuery(q.GetProperty("kql").GetString()));
        if (!run.Wait(TimeSpan.FromSeconds(20))) err = "timeout";
        else { err = string.IsNullOrEmpty(run.Result.Error) ? null : run.Result.Error; if (err == null) rows = run.Result.RowCount; }
    }
    catch (Exception e) { err = (e.InnerException ?? e).Message; }
    o.WriteLine(JsonSerializer.Serialize(new { id = q.GetProperty("id"), rows, error = err }));
}
o.Flush();
Environment.Exit(0);
