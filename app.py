import pandas as pd
import streamlit as st

st.set_page_config(page_title="Auditoria de Logs - ASSI", layout="wide")


@st.cache_data
def carregar_dados():
    return pd.read_parquet("logs_auditoria.parquet")


df = carregar_dados()

dataset_id = str(df["dataset_id"].iloc[0])
inicio_ts = df["timestamp"].min().strftime("%d/%m/%Y %H:%M")
fim_ts = df["timestamp"].max().strftime("%d/%m/%Y %H:%M")

st.title("Auditoria de Logs - Sistema E-commerce")
st.caption(f"Disciplina: Auditoria e Segurança de Sistemas de Informação | Dataset: {dataset_id} | Período (UTC): {inicio_ts} até {fim_ts}")

tab_resumo, tab_waf, tab_erros, tab_pedidos, tab_conclusao = st.tabs(
    ["Resumo Geral", "Segurança (WAF)", "Erros e Latência", "Pedidos e Trace", "Conclusão"]
)

with tab_resumo:
    st.subheader("Visão Geral dos Logs")

    total_logs = len(df)
    total_info = int((df["level"] == "INFO").sum())
    total_warn = int((df["level"] == "WARN").sum())
    total_error = int((df["level"] == "ERROR").sum())

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total de Registros", f"{total_logs:,}")
    col2.metric("INFO", f"{total_info:,}")
    col3.metric("WARN", f"{total_warn:,}")
    col4.metric("ERROR", f"{total_error:,}")

    st.subheader("Quantidade de Logs por Serviço")
    por_servico = (
        df.groupby(["service", "level"], observed=True)
        .size()
        .unstack(fill_value=0)
    )
    st.bar_chart(por_servico)

    st.subheader("Logs ao Longo do Tempo (por hora)")
    por_hora = (
        df.assign(hora=df["timestamp"].dt.tz_localize(None).dt.floor("1h"))
        .groupby(["hora", "level"], observed=True)
        .size()
        .unstack(fill_value=0)
    )
    st.line_chart(por_hora)

with tab_waf:
    st.subheader("Análise de Ataques no WAF (waf-edge)")

    df_waf = df[df["service"] == "waf-edge"]
    total_waf = len(df_waf)
    waf_200 = int((df_waf["status"] == 200).sum())
    auth_401 = int(((df["service"] == "auth-service") & (df["status"] == 401)).sum())

    c1, c2, c3 = st.columns(3)
    c1.metric("Requisições Bloqueadas no WAF", f"{total_waf:,}")
    c2.metric("Ataques com HTTP 200", waf_200)
    c3.metric("Erros 401 no auth-service (usuários)", f"{auth_401:,}")

    st.write(
        "Todas as tentativas de ataque registradas no `waf-edge` foram bloqueadas (HTTP 401, 403 ou 429). "
        "Os erros 401 no `auth-service` vieram de usuários normais errando a senha em apps e navegadores."
    )

    st.subheader("IPs e Rotas Atacadas")
    tabela_waf = (
        df_waf.groupby(["client_ip", "country", "user_agent", "method", "route", "status"], observed=True)
        .size()
        .reset_index(name="quantidade")
        .sort_values("quantidade", ascending=False)
    )
    st.dataframe(tabela_waf, hide_index=True)

    st.subheader("Bloqueios no WAF por Hora")
    waf_hora = (
        df_waf.assign(hora=df_waf["timestamp"].dt.tz_localize(None).dt.floor("1h"))
        .groupby(["hora", "client_ip"], observed=True)
        .size()
        .unstack(fill_value=0)
    )
    st.line_chart(waf_hora)

with tab_erros:
    st.subheader("Principais Erros e Avisos nos Serviços")

    df_anomalias = df[(df["level"].isin(["WARN", "ERROR"])) | (df["status"] >= 400)]
    tabela_erros = (
        df_anomalias.groupby(["service", "level", "status", "event"], observed=True)
        .size()
        .reset_index(name="ocorrencias")
        .sort_values("ocorrencias", ascending=False)
    )
    st.dataframe(tabela_erros.head(20), hide_index=True)

    st.subheader("Falhas Críticas ao Longo do Tempo")
    eventos_criticos = [
        "payment_gateway_timeout",
        "circuit_breaker_open",
        "checkout_payment_failed",
        "database_connection_timeout",
    ]
    falhas_tempo = (
        df[df["event"].isin(eventos_criticos)]
        .assign(hora=df["timestamp"].dt.tz_localize(None).dt.floor("1h"))
        .groupby(["hora", "event"], observed=True)
        .size()
        .unstack(fill_value=0)
    )
    st.line_chart(falhas_tempo)

    st.subheader("Latência por Serviço (ms)")
    st.caption("Obs.: eventos iniciais de fila (checkout_received e checkout_started) foram desconsiderados porque têm duração 0.")

    df_lat = df[df["duration_ms"].notna() & (~df["event"].isin(["checkout_received", "checkout_started"]))]
    stats_lat = (
        df_lat.groupby("service", observed=True)["duration_ms"]
        .agg(
            eventos="count",
            media="mean",
            mediana_p50="median",
            p95=lambda s: s.quantile(0.95),
            p99=lambda s: s.quantile(0.99),
            maximo="max",
        )
        .astype({"media": float, "mediana_p50": float, "p95": float, "p99": float, "maximo": float})
        .round(1)
        .reset_index()
        .sort_values("p99", ascending=False)
    )
    st.dataframe(stats_lat, hide_index=True)

    st.bar_chart(stats_lat.set_index("service")[["mediana_p50", "p95", "p99"]])

with tab_pedidos:
    st.subheader("Integridade dos Pedidos")

    df_compras_raw = df[df["event"] == "purchase_completed"]
    df_compras = df_compras_raw.drop_duplicates(subset=["order_id"])

    total_eventos_compra = len(df_compras_raw)
    pedidos_unicos = len(df_compras)
    duplicados = total_eventos_compra - pedidos_unicos
    valores_invalidos = int((df_compras["order_value"] <= 0).sum())
    receita_total = float(df_compras["order_value"].sum())
    ticket_medio = float(df_compras["order_value"].mean()) if pedidos_unicos else 0.0

    traces_com_erro = set(df[df["status"] >= 400]["trace_id"].dropna().unique())
    compras_com_erro = int(df_compras["trace_id"].isin(traces_com_erro).sum())

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Pedidos Únicos", f"{pedidos_unicos:,}")
    k2.metric("Pedidos Duplicados", duplicados)
    k3.metric("Valores <= 0", valores_invalidos)
    k4.metric("Compras em Traces c/ Erro", compras_com_erro)

    st.write(f"Receita total auditada: **R$ {receita_total:,.2f}** | Ticket médio: **R$ {ticket_medio:,.2f}**")

    falhas_checkout = int((df["event"] == "checkout_payment_failed").sum())
    st.write(f"Total de falhas de pagamento no checkout (`checkout_payment_failed`): **{falhas_checkout:,}**")

    st.divider()
    st.subheader("Consultar Eventos por trace_id")

    tipo_exemplo = st.selectbox(
        "Escolha um tipo de exemplo:",
        [
            "Compra concluída",
            "Falha no pagamento (com liberação de estoque)",
            "Estoque insuficiente",
        ],
    )

    if tipo_exemplo == "Compra concluída":
        exemplos = df[df["event"] == "purchase_completed"]["trace_id"].dropna().unique()[:15]
    elif tipo_exemplo.startswith("Falha"):
        exemplos = df[df["event"] == "payment_gateway_timeout"]["trace_id"].dropna().unique()[:15]
    else:
        exemplos = df[df["event"] == "insufficient_stock"]["trace_id"].dropna().unique()[:15]

    trace_sel = st.selectbox("Selecione um trace_id de exemplo:", exemplos)
    trace_digitado = st.text_input("Ou cole um trace_id aqui:")
    trace_busca = trace_digitado.strip() if trace_digitado.strip() else trace_sel

    if trace_busca:
        colunas_trace = [
            "timestamp",
            "service",
            "event",
            "status",
            "duration_ms",
            "order_id",
            "order_value",
        ]
        df_trace = df[df["trace_id"] == trace_busca].sort_values("timestamp")[colunas_trace]
        if df_trace.empty:
            st.warning("Nenhum log encontrado para esse trace_id.")
        else:
            st.dataframe(df_trace, hide_index=True)

with tab_conclusao:
    st.subheader("Principais Pontos Encontrados na Auditoria")
    st.markdown(
        """
        - **Segurança de borda:** O `waf-edge` bloqueou todos os ataques automatizados (SQL Injection, Path Traversal e Brute Force) vindos de 4 IPs suspeitos. Nenhum ataque passou com HTTP 200, mas seria bom bloquear esses IPs de forma automática após várias tentativas.
        - **Disponibilidade no pagamento:** O `payment-gateway` teve muitos timeouts (HTTP 504) e aberturas de circuit breaker (HTTP 503), o que causou falhas no `checkout-service` (HTTP 502) e perda de vendas.
        - **Banco de dados no catálogo:** O `catalog-api` apresentou vários erros de `database_connection_timeout`, fazendo a latência p99 subir bastante. Vale revisar o pool de conexões e usar cache.
        - **Erros internos (HTTP 500):** Apareceram erros `upstream_error` em vários microsserviços, precisando de investigação nos logs da aplicação.
        - **Integridade financeira:** Não há pedidos duplicados nem valores negativos/zerados, e quando o pagamento falha o sistema libera o estoque corretamente (`stock_released`).
        """
    )
