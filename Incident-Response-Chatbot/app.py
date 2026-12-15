import streamlit as st
import pandas as pd
import logging

st.set_page_config(page_title="Incident Response Chatbot", page_icon="🛡️", layout="wide")
st.title("🛡️ Incident Response Chatbot (IRC)")
st.caption("AI-Powered Cybersecurity Incident Response")
st.caption("Use synthetic or sanitized incidents only. External AI and threat intelligence services receive data.")

@st.cache_resource
def load_agent():
    from backend import incident_response_agent
    return incident_response_agent

if "messages" not in st.session_state:
    st.session_state.messages = []
    st.session_state.ended = False

with st.sidebar:
    st.header("About IRC")
    st.write("Agentic RAG · Groq LLM · MITRE ATT&CK · Threat Intelligence")
    if st.button("New Incident"):
        st.session_state.messages = []
        st.session_state.ended = False
        st.rerun()
    if st.button("End Session"):
        st.session_state.ended = True
        st.rerun()

def display_response(result):
    st.write("Incident type:", result.get("incident_type", "Unknown"))
    st.write("Status:", result.get("status"))
    for key in ("severity", "verification_status", "correction_attempts"):
        if result.get(key) is not None:
            st.write(key.replace("_", " ").capitalize() + ":", result[key])
    if "selected_tools" in result:
        st.write("Selected tools:", ", ".join(result["selected_tools"]) or "None")
    for key, title in [("threat_intelligence", "Threat Intelligence"), ("mitre_attack", "MITRE ATT&CK Mapping"), ("checklist", "Recommended Response Checklist"), ("sources", "Reference Sources")]:
        if result.get(key):
            table = pd.DataFrame(result[key])
            if key == "checklist":
                table = table.sort_values("priority")
                table["citations"] = table["citations"].apply(lambda x: ", ".join(map(str, x)))
            st.subheader(title)
            st.dataframe(table, hide_index=True)
    for question in result.get("questions") or []:
        st.write(question)
    if result.get("reason"):
        st.write(result["reason"])
    if result.get("deadlines"):
        st.write("Reporting deadlines:", result["deadlines"])
    st.warning("Human approval is required before taking action.")

for message in st.session_state.messages:
    with st.chat_message(message["role"]):
        if isinstance(message["content"], dict):
            display_response(message["content"])
        else:
            st.write(message["content"])

if st.session_state.ended:
    st.info("Session ended. Select New Incident to start again.")

if incident := st.chat_input("Describe your cybersecurity incident...", disabled=st.session_state.ended):
    if incident.strip().lower() in ("exit", "resolved"):
        st.session_state.ended = True
        st.rerun()
    st.session_state.messages.append({"role": "user", "content": incident})
    with st.chat_message("user"):
        st.write(incident)
    history = "\n".join(m["content"] for m in st.session_state.messages if m["role"] == "user")
    with st.chat_message("assistant"):
        with st.spinner("IRC is investigating..."):
            try:
                result = load_agent()(history)
            except Exception as error:
                logging.exception("IRC initialization failed")
                result = {"status": "abstain", "reason": "Backend initialization failed. Check local configuration and internet connection."}
        display_response(result)
    st.session_state.messages.append({"role": "assistant", "content": result})
