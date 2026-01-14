import streamlit as st
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import seaborn as sns

# -------------------------------
# Page Configuration
# -------------------------------
st.set_page_config(
    page_title="Network Anomaly Detection System",
    layout="wide",
    initial_sidebar_state="expanded"
)

# -------------------------------
# Custom CSS for Professional UI
# -------------------------------
st.markdown("""
<style>
    .main {
        background-color: #f6f8fa;
    }
    h1, h2, h3 {
        color: #1f2933;
    }
    .metric-box {
        background-color: white;
        padding: 20px;
        border-radius: 8px;
        box-shadow: 0 1px 4px rgba(0,0,0,0.1);
    }
    .sidebar .sidebar-content {
        background-color: #111827;
        color: white;
    }
</style>
""", unsafe_allow_html=True)

# -------------------------------
# Load Artifacts
# -------------------------------
model = joblib.load("isolation_forest.pkl")
scaler = joblib.load("scaler.pkl")
df = pd.read_csv("flow_data.csv")

# -------------------------------
# Sidebar
# -------------------------------
st.sidebar.title("Navigation")
page = st.sidebar.radio(
    "Select Section",
    ["Overview", "Data Exploration", "Anomaly Analysis", "Live Prediction"]
)

# -------------------------------
# Header
# -------------------------------
st.title("Network Traffic Anomaly Detection")
st.caption("Isolation Forest based network intrusion detection system")

# ===============================
# OVERVIEW PAGE
# ===============================
if page == "Overview":

    total_flows = len(df)
    anomalies = (df["anomaly"] == "Anomaly").sum()
    normal = (df["anomaly"] == "Normal").sum()

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric("Total Network Flows", total_flows)

    with col2:
        st.metric("Normal Flows", normal)

    with col3:
        st.metric("Anomalous Flows", anomalies)

    st.markdown("---")

    st.subheader("Anomaly Distribution")
    fig, ax = plt.subplots()
    sns.countplot(x="anomaly", data=df, ax=ax)
    ax.set_xlabel("Traffic Type")
    ax.set_ylabel("Number of Flows")
    st.pyplot(fig)

# ===============================
# DATA EXPLORATION
# ===============================
elif page == "Data Exploration":

    st.subheader("Flow-Level Dataset")
    st.dataframe(df, use_container_width=True)

    st.markdown("---")

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Protocol Distribution")
        fig, ax = plt.subplots()
        sns.countplot(x="protocol", data=df, ax=ax)
        st.pyplot(fig)

    with col2:
        st.subheader("Packet Count vs Byte Count")
        fig, ax = plt.subplots()
        sns.scatterplot(
            x="packet_count",
            y="byte_count",
            hue="protocol",
            data=df,
            ax=ax
        )
        st.pyplot(fig)

# ===============================
# ANOMALY ANALYSIS
# ===============================
elif page == "Anomaly Analysis":

    st.subheader("Anomalous Traffic Behavior")

    fig, ax = plt.subplots()
    sns.scatterplot(
        x="packet_count",
        y="byte_count",
        hue="anomaly",
        data=df,
        palette={"Normal": "#2ca02c", "Anomaly": "#d62728"},
        ax=ax
    )
    ax.set_xlabel("Packet Count")
    ax.set_ylabel("Byte Count")
    st.pyplot(fig)

    st.markdown("---")

    st.subheader("Detected Malicious Source IPs")

    malicious_ips = df[df["anomaly"] == "Anomaly"]["src_ip"].unique()

    if len(malicious_ips) == 0:
        st.info("No anomalous IP addresses detected.")
    else:
        st.table(pd.DataFrame(malicious_ips, columns=["Source IP"]))

# ===============================
# MANUAL PREDICTION
# ===============================
else:

    st.subheader("Flow Inspection")

    with st.form("prediction_form"):
        col1, col2, col3 = st.columns(3)

        with col1:
            packet_count = st.number_input("Packet Count", min_value=1)

        with col2:
            byte_count = st.number_input("Byte Count", min_value=1)

        with col3:
            ttl_mean = st.number_input("Mean TTL", min_value=1.0)

        submit = st.form_submit_button("Run Detection")

    if submit:
        X = scaler.transform([[packet_count, byte_count, ttl_mean]])
        prediction = model.predict(X)

        st.markdown("---")

        if prediction[0] == -1:
            st.error("Result: Anomalous Network Flow")
        else:
            st.success("Result: Normal Network Flow")
