import pandas as pd
import streamlit as st

from detector import score_url

st.set_page_config(
    page_title="Phishing URL Detection",
    layout="wide",
)

st.title("Phishing URL Detection")
st.write("Analyze individual URLs or batch lists using lexical, host, domain, and lure-keyword indicators.")

tab_single, tab_batch = st.tabs(["Single URL Analysis", "Batch URL Scan"])

with tab_single:
    url_input = st.text_input(
        "Enter a URL to inspect",
        placeholder="https://example.com/login/verify",
    )

    if st.button("Analyze URL", type="primary"):
        if not url_input.strip():
            st.warning("Please enter a URL first.")
        else:
            res = score_url(url_input.strip())
            feat = res["features"]

            c1, c2, c3 = st.columns(3)
            c1.metric("Risk Score", f"{res['risk_score']} / 100")
            c2.metric("Risk Level", res["risk_level"])
            c3.metric("Verdict", res["verdict"])

            st.subheader("Triggered Indicators")
            if res["reasons"]:
                for reason in res["reasons"]:
                    st.write(f"- {reason}")
            else:
                st.success("No high-risk lexical or host indicators triggered.")

            st.subheader("Extracted URL Features")
            feature_rows = [
                {"Feature": "Hostname", "Value": feat["hostname"]},
                {"Feature": "TLD", "Value": feat["tld"] or "N/A"},
                {"Feature": "URL Length", "Value": feat["url_length"]},
                {"Feature": "Hostname Length", "Value": feat["hostname_length"]},
                {"Feature": "Subdomain Count", "Value": feat["subdomain_count"]},
                {"Feature": "Dot Count", "Value": feat["dot_count"]},
                {"Feature": "Hyphen Count (Host)", "Value": feat["hyphen_count"]},
                {"Feature": "Digit Count", "Value": feat["digit_count"]},
                {"Feature": "IP Address Host", "Value": str(feat["is_ip_host"])},
                {"Feature": "Punycode (xn--)", "Value": str(feat["is_punycode"])},
                {"Feature": "URL Shortener", "Value": str(feat["is_shortener"])},
                {"Feature": "Suspicious TLD", "Value": str(feat["has_suspicious_tld"])},
                {"Feature": "'@' Symbol Present", "Value": str(feat["has_at_symbol"])},
                {"Feature": "Matched Lure Keywords", "Value": ", ".join(feat["matched_keywords"]) or "None"},
            ]
            st.dataframe(pd.DataFrame(feature_rows), use_container_width=True, hide_index=True)

with tab_batch:
    bulk_text = st.text_area(
        "Paste URLs (one per line)",
        height=180,
        placeholder="https://google.com\nhttp://192.168.1.50/account/verify\nhttps://bit.ly/3xyz",
    )
    uploaded_file = st.file_uploader("Or upload a .txt or .csv file", type=["txt", "csv"])

    batch_urls = []
    if bulk_text.strip():
        batch_urls.extend([line.strip() for line in bulk_text.splitlines() if line.strip()])

    if uploaded_file is not None:
        content = uploaded_file.getvalue().decode("utf-8", errors="ignore")
        if uploaded_file.name.lower().endswith(".csv"):
            csv_df = pd.read_csv(uploaded_file)
            col = "url" if "url" in csv_df.columns else csv_df.columns[0]
            batch_urls.extend([str(x).strip() for x in csv_df[col].dropna() if str(x).strip()])
        else:
            batch_urls.extend([line.strip() for line in content.splitlines() if line.strip()])

    if st.button("Scan Batch URLs"):
        unique_urls = list(dict.fromkeys(batch_urls))
        if not unique_urls:
            st.warning("Provide at least one URL via text box or file upload.")
        else:
            scored = [score_url(u) for u in unique_urls]
            summary_df = pd.DataFrame(
                [
                    {
                        "URL": item["url"],
                        "Hostname": item["hostname"],
                        "Risk Score": item["risk_score"],
                        "Risk Level": item["risk_level"],
                        "Verdict": item["verdict"],
                        "Indicators": " | ".join(item["reasons"]) if item["reasons"] else "None",
                    }
                    for item in scored
                ]
            )
            st.dataframe(summary_df, use_container_width=True, hide_index=True)

            csv
