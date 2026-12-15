import glob
import gzip
import json
import pandas as pd

arquivos = glob.glob("ecommerce_*.jsonl.gz")

arquivo_entrada = arquivos[0]
arquivo_saida = "logs_auditoria.parquet"


colunas = [
    "timestamp",
    "level",
    "service",
    "host",
    "trace_id",
    "span_id",
    "parent_span_id",
    "client_ip",
    "country",
    "user_agent",
    "method",
    "route",
    "status",
    "duration_ms",
    "user_id",
    "event",
    "order_id",
    "order_value",
    "dataset_id",
]

dados = {col: [] for col in colunas}

with gzip.open(arquivo_entrada, "rt", encoding="utf-8") as f:
    for linha in f:
        item = json.loads(linha)
        for col in colunas:
            dados[col].append(item.get(col))

df = pd.DataFrame(dados)

df["timestamp"] = pd.to_datetime(df["timestamp"], format="ISO8601", utc=True)
df["status"] = pd.array(df["status"], dtype="Int16")
df["duration_ms"] = pd.to_numeric(df["duration_ms"], errors="coerce").astype("float32")
df["order_value"] = pd.to_numeric(df["order_value"], errors="coerce").astype("float64")

for col in ["level", "service", "host", "country", "user_agent", "method", "route", "event", "dataset_id"]:
    df[col] = df[col].astype("category")

df.to_parquet(arquivo_saida, index=False)
print(f"Arquivo salvo: {arquivo_saida} ({len(df):,} registros)")