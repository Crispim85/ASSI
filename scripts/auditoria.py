import pandas as pd

df = pd.read_parquet("logs_auditoria.parquet")

print(f"Dataset: {df['dataset_id'].iloc[0]}")
print(f"Total de logs: {len(df):,}")
print(f"Periodo (UTC): {df['timestamp'].min()} ate {df['timestamp'].max()}")

print("\nLogs por nivel:")
print(df["level"].value_counts().to_string())

print("\nLogs por servico:")
print(df["service"].value_counts().to_string())

print("\nTop 10 eventos de erro ou aviso:")
anomalias = df[(df["level"].isin(["WARN", "ERROR"])) | (df["status"] >= 400)]
top_erros = (
    anomalias.groupby(["service", "level", "status", "event"], observed=True)
    .size()
    .sort_values(ascending=False)
    .head(10)
)
print(top_erros.to_string())

print("\nSeguranca (waf-edge):")
waf = df[df["service"] == "waf-edge"]
print(f"Total bloqueado no WAF: {len(waf):,}")
print(f"Ataques com HTTP 200: {(waf['status'] == 200).sum()}")
print("IPs no WAF:")
print(waf.groupby(["client_ip", "country", "user_agent"], observed=True).size().sort_values(ascending=False).to_string())

print("\nLatencia por servico (ms):")
df_lat = df[df["duration_ms"].notna() & (~df["event"].isin(["checkout_received", "checkout_started"]))]
latencia = df_lat.groupby("service", observed=True)["duration_ms"].agg(
    p50="median",
    p95=lambda s: s.quantile(0.95),
    p99=lambda s: s.quantile(0.99),
).astype(float).round(1)
print(latencia.sort_values("p99", ascending=False).to_string())

print("\nConferencia financeira (purchase_completed):")
compras = df[df["event"] == "purchase_completed"]
unicas = compras.drop_duplicates(subset=["order_id"])
print(f"Eventos de compra: {len(compras):,}")
print(f"Pedidos unicos: {len(unicas):,}")
print(f"Pedidos duplicados: {len(compras) - len(unicas)}")
print(f"Valores <= 0: {(unicas['order_value'] <= 0).sum()}")
print(f"Receita total: R$ {unicas['order_value'].sum():,.2f}")
