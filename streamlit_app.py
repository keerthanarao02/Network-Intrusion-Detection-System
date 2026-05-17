
import streamlit as st
import numpy as np
import joblib

# Load trained model
model = joblib.load('model.pkl')

st.set_page_config(
    page_title="Network Intrusion Detection System",
    page_icon="🛡️",
    layout="centered"
)

st.title("🛡️ Network Intrusion Detection System")
st.markdown("Predict different types of network intrusions using machine learning.")

st.subheader("Enter Network Parameters")

# Attack type
attack = st.selectbox(
    "Attack",
    options=[0, 1, 2, 3],
    format_func=lambda x: {
        0: "Other",
        1: "neptune",
        2: "normal",
        3: "satan"
    }[x]
)

# Numerical Inputs
count = st.number_input(
    "Number of connections to the same destination host as the current connection in the past two seconds",
    min_value=0.0,
    value=0.0
)

dst_host_diff_srv_rate = st.number_input(
    "Percentage of connections to different services among dst_host_count",
    min_value=0.0,
    value=0.0
)

dst_host_same_src_port_rate = st.number_input(
    "Percentage of connections to same source port among dst_host_srv_count",
    min_value=0.0,
    value=0.0
)

dst_host_same_srv_rate = st.number_input(
    "Percentage of connections to same service among dst_host_count",
    min_value=0.0,
    value=0.0
)

dst_host_srv_count = st.number_input(
    "Number of connections having the same port number",
    min_value=0.0,
    value=0.0
)

# Flag
flag = st.selectbox(
    "Status of the connection – Normal or Error",
    options=[0, 1, 2],
    format_func=lambda x: {
        0: "Other",
        1: "S0",
        2: "SF"
    }[x]
)

last_flag = st.number_input(
    "Last Flag",
    min_value=0.0,
    value=0.0
)

logged_in = st.number_input(
    "1 if successfully logged in; 0 otherwise",
    min_value=0.0,
    max_value=1.0,
    value=0.0
)

same_srv_rate = st.number_input(
    "Percentage of same service connections among count",
    min_value=0.0,
    value=0.0
)

serror_rate = st.number_input(
    "Percentage of connections with S0/S1/S2/S3 flags among count",
    min_value=0.0,
    value=0.0
)

service_http = st.selectbox(
    "Destination network service used HTTP or not",
    options=[0, 1],
    format_func=lambda x: {
        0: "No",
        1: "Yes"
    }[x]
)

# Predict button
if st.button("Predict Attack Type"):

    int_features = [
        attack,
        count,
        dst_host_diff_srv_rate,
        dst_host_same_src_port_rate,
        dst_host_same_srv_rate,
        dst_host_srv_count,
        flag,
        last_flag,
        logged_in,
        same_srv_rate,
        serror_rate,
        service_http
    ]

    # One-hot encoding for attack
    if int_features[0] == 0:
        f_features = [0, 0, 0] + int_features[1:]
    elif int_features[0] == 1:
        f_features = [1, 0, 0] + int_features[1:]
    elif int_features[0] == 2:
        f_features = [0, 1, 0] + int_features[1:]
    else:
        f_features = [0, 0, 1] + int_features[1:]

    # One-hot encoding for flag
    if f_features[6] == 0:
        fn_features = f_features[:6] + [0, 0] + f_features[7:]
    elif f_features[6] == 1:
        fn_features = f_features[:6] + [1, 0] + f_features[7:]
    else:
        fn_features = f_features[:6] + [0, 1] + f_features[7:]

    final_features = [np.array(fn_features)]

    prediction = model.predict(final_features)

    # Convert prediction to label
    if prediction == 0:
        output = 'Normal'
    elif prediction == 1:
        output = 'DOS'
    elif prediction == 2:
        output = 'PROBE'
    elif prediction == 3:
        output = 'R2L'
    else:
        output = 'U2R'

    st.success(f"Predicted Attack Type: {output}")
