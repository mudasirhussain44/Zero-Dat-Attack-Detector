import streamlit as st
import pandas as pd
from pathlib import Path
import plotly.express as px
import plotly.graph_objects as go


# ============================================================
# PAGE CONFIG
# ============================================================

st.set_page_config(
    page_title="Zero-Day Attack Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "source_data"

SECURITY_EVENTS = DATA_DIR / "security_events.csv"
DETECTED_EVENTS = DATA_DIR / "detected_events.csv"
ANOMALY_RESULTS = DATA_DIR / "anomaly_results.csv"
FINAL_RISK = DATA_DIR / "final_risk_results.csv"
SECURITY_ANALYSIS = DATA_DIR / "security_analysis.csv"
AI_ANALYSIS = DATA_DIR / "ai_analysis.csv"


# ============================================================
# RISK CONFIGURATION
# ============================================================

RISK_LEVELS = [
    "MINIMAL",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL"
]

DEFAULT_RISK_COLORS = {
    "MINIMAL": "#22c55e",
    "LOW": "#3b82f6",
    "MEDIUM": "#eab308",
    "HIGH": "#f97316",
    "CRITICAL": "#ef4444"
}

RISK_ICONS = {
    "MINIMAL": "🟢",
    "LOW": "🔵",
    "MEDIUM": "🟡",
    "HIGH": "🟠",
    "CRITICAL": "🔴"
}


# ============================================================
# SESSION STATE
# ============================================================

if "risk_colors" not in st.session_state:
    st.session_state.risk_colors = DEFAULT_RISK_COLORS.copy()

if "pending_colors" not in st.session_state:
    st.session_state.pending_colors = DEFAULT_RISK_COLORS.copy()

if "dashboard_bg" not in st.session_state:
    st.session_state.dashboard_bg = "#07111f"

if "dashboard_card" not in st.session_state:
    st.session_state.dashboard_card = "#0d1b2a"


# ============================================================
# CUSTOM CSS
# ============================================================

def apply_theme():

    bg = st.session_state.dashboard_bg
    card = st.session_state.dashboard_card

    css = """
    <style>

    .stApp {
        background: __BG__;
    }

    .main .block-container {
        max-width: 100%;
        padding-top: 1rem;
        padding-left: 2rem;
        padding-right: 2rem;
        padding-bottom: 2rem;
    }

    section[data-testid="stSidebar"] {
        background: #050b14;
        border-right: 1px solid #1e3a52;
    }

    section[data-testid="stSidebar"] * {
        font-family: "Courier New", monospace;
    }

    .dashboard-header {
        background: linear-gradient(90deg, rgba(8, 20, 35, 0.98), rgba(10, 31, 49, 0.98));
        border: 1px solid #1e5a78;
        border-radius: 14px;
        padding: 20px 28px;
        margin-bottom: 18px;
        box-shadow: 0 0 25px rgba(0, 200, 255, 0.08);
    }

    .dashboard-title {
        font-family: "Courier New", monospace;
        font-size: 30px;
        font-weight: 800;
        letter-spacing: 1px;
        color: #67e8f9;
        margin: 0;
    }

    .dashboard-subtitle {
        color: #94a3b8;
        font-size: 13px;
        margin-top: 5px;
    }

    .kpi-card {
        background: __CARD__;
        border: 1px solid #1e3a52;
        border-radius: 12px;
        padding: 16px 18px;
        min-height: 105px;
        box-shadow: 0 5px 20px rgba(0, 0, 0, 0.18);
        transition: 0.2s;
    }

    .kpi-card:hover {
        border-color: #22d3ee;
        transform: translateY(-2px);
    }

    .kpi-label {
        color: #94a3b8;
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 1px;
    }

    .kpi-value {
        color: #f8fafc;
        font-size: 28px;
        font-weight: 800;
        margin-top: 8px;
    }

    .section-title {
        color: #67e8f9;
        font-size: 18px;
        font-weight: 700;
        margin-top: 12px;
        margin-bottom: 10px;
        letter-spacing: 0.5px;
    }

    .risk-badge {
        display: inline-block;
        padding: 4px 9px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 11px;
    }

    .info-box {
        background: rgba(8, 20, 35, 0.85);
        border: 1px solid #164e63;
        border-radius: 10px;
        padding: 14px;
        margin-bottom: 12px;
        color: #cbd5e1;
    }

    .footer {
        text-align: center;
        color: #64748b;
        font-size: 11px;
        margin-top: 30px;
        padding: 15px;
        border-top: 1px solid #1e293b;
    }

    /* Power BI style compact report layout */
    [data-testid="stHorizontalBlock"] {
        gap: 0.75rem;
    }

    [data-testid="stVerticalBlockBorderWrapper"] {
        border-radius: 10px;
    }

    </style>
    """

    css = css.replace("__BG__", bg).replace("__CARD__", card)

    st.markdown(css, unsafe_allow_html=True)


apply_theme()


# ============================================================
# DATA LOADING
# ============================================================

@st.cache_data
def load_csv(path):

    if not path.exists():
        return pd.DataFrame()

    try:
        return pd.read_csv(path)
    except Exception:
        return pd.DataFrame()


security_df = load_csv(SECURITY_EVENTS)
detected_df = load_csv(DETECTED_EVENTS)
anomaly_df = load_csv(ANOMALY_RESULTS)
risk_df = load_csv(FINAL_RISK)
analysis_df = load_csv(SECURITY_ANALYSIS)
ai_df = load_csv(AI_ANALYSIS)


# ============================================================
# PREPARE MASTER DATA
# ============================================================

def prepare_master_data():

    # Prefer final risk data
    if not risk_df.empty:
        df = risk_df.copy()

    elif not detected_df.empty:
        df = detected_df.copy()

    elif not security_df.empty:
        df = security_df.copy()

    else:
        return pd.DataFrame()

    # --------------------------------------------------------
    # Risk Level
    # --------------------------------------------------------

    risk_candidates = [
        "final_risk_level",
        "risk_level",
        "risk",
        "severity"
    ]

    risk_column = None

    for col in risk_candidates:
        if col in df.columns:
            risk_column = col
            break

    if risk_column:
        df["_risk_original"] = (
            df[risk_column]
            .astype(str)
            .str.upper()
            .str.strip()
        )
    else:
        df["_risk_original"] = "MINIMAL"


    # --------------------------------------------------------
    # Risk Score
    # --------------------------------------------------------

    score_candidates = [
        "risk_score",
        "final_risk_score",
        "score"
    ]

    score_column = None

    for col in score_candidates:
        if col in df.columns:
            score_column = col
            break

    if score_column:
        df["_risk_score"] = pd.to_numeric(
            df[score_column],
            errors="coerce"
        ).fillna(0)
    else:
        df["_risk_score"] = 0


    # --------------------------------------------------------
    # Process
    # --------------------------------------------------------

    process_candidates = [
        "process_name",
        "process",
        "executable",
        "file_name",
        "filename"
    ]

    process_column = None

    for col in process_candidates:
        if col in df.columns:
            process_column = col
            break

    if process_column:
        df["_process"] = df[process_column].astype(str)
    else:
        df["_process"] = "Unknown"


    # --------------------------------------------------------
    # Event ID
    # --------------------------------------------------------

    if "event_id" in df.columns:
        df["_event_id"] = df["event_id"].astype(str)
    else:
        df["_event_id"] = df.index.astype(str)


    # --------------------------------------------------------
    # Threat Classification
    # --------------------------------------------------------

    threat_candidates = [
        "threat_classification",
        "classification",
        "threat_type",
        "analysis_status"
    ]

    threat_column = None

    for col in threat_candidates:
        if col in df.columns:
            threat_column = col
            break

    if threat_column:
        df["_threat_classification"] = (
            df[threat_column].astype(str)
        )
    else:
        df["_threat_classification"] = "Unknown"


    # IMPORTANT:
    # Risk is ALWAYS preserved.
    # Color changes only affect visual presentation.

    df["_risk_display"] = df["_risk_original"]

    return df


master_df = prepare_master_data()


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def risk_color(level):

    return st.session_state.risk_colors.get(
        level,
        "#64748b"
    )


def risk_badge(level):

    color = risk_color(level)

    return f"""
    <span class="risk-badge"
          style="
          background:{color}22;
          color:{color};
          border:1px solid {color};
          ">
        {RISK_ICONS.get(level, "⚪")} {level}
    </span>
    """


def safe_count(level):

    if master_df.empty:
        return 0

    return int(
        (master_df["_risk_original"] == level).sum()
    )


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown(
        """
        <div style="
            font-size:22px;
            font-weight:800;
            color:#67e8f9;
            margin-bottom:5px;
        ">
        🛡️ ZERO-DAY
        </div>

        <div style="
            color:#64748b;
            font-size:11px;
            margin-bottom:20px;
        ">
        ATTACK DETECTION SYSTEM
        </div>
        """,
        unsafe_allow_html=True
    )


    # --------------------------------------------------------
    # NAVIGATION
    # --------------------------------------------------------

    page = st.radio(
        "NAVIGATION",
        [
            "Dashboard",
            "Color Control",
            "Mitigation",
            "Use Cases",
            "Event Log",
            "Threat Hunting",
            "AI Intel",
            "System"
        ]
    )


    st.divider()


    # ========================================================
    # DASHBOARD APPEARANCE
    # ========================================================

    st.markdown("### 🎨 DASHBOARD APPEARANCE")

    st.caption(
        "Change visual appearance only. "
        "Security data remains unchanged."
    )


    new_bg = st.color_picker(
        "Background Color",
        st.session_state.dashboard_bg
    )

    new_card = st.color_picker(
        "Card Color",
        st.session_state.dashboard_card
    )


    if st.button(
        "🎨 APPLY BACKGROUND",
        use_container_width=True
    ):

        st.session_state.dashboard_bg = new_bg
        st.session_state.dashboard_card = new_card

        st.rerun()


    if st.button(
        "↩️ RESET BACKGROUND",
        use_container_width=True
    ):

        st.session_state.dashboard_bg = "#07111f"
        st.session_state.dashboard_card = "#0d1b2a"

        st.rerun()


    st.divider()


    # ========================================================
    # RISK COLOR CONTROL
    # ========================================================

    st.markdown("### 🎨 RISK COLORS")

    st.caption(
        "Colors only. Risk levels cannot be changed."
    )


    for level in RISK_LEVELS:

        current_color = st.session_state.pending_colors[level]

        st.session_state.pending_colors[level] = st.color_picker(
            f"{RISK_ICONS[level]} {level}",
            current_color,
            key=f"risk_color_{level}"
        )


    if st.button(
        "🎨 APPLY RISK COLORS",
        use_container_width=True
    ):

        st.session_state.risk_colors = (
            st.session_state.pending_colors.copy()
        )

        st.rerun()


    if st.button(
        "↩️ RESET RISK COLORS",
        use_container_width=True
    ):

        st.session_state.risk_colors = (
            DEFAULT_RISK_COLORS.copy()
        )

        st.session_state.pending_colors = (
            DEFAULT_RISK_COLORS.copy()
        )

        st.rerun()


# ============================================================
# DASHBOARD PAGE
# ============================================================

if page == "Dashboard":

    # --------------------------------------------------------
    # HEADER
    # --------------------------------------------------------

    st.markdown(
        """
        <div class="dashboard-header">

            <div class="dashboard-title">
                🛡️ ZERO-DAY ATTACK DETECTION & ANALYSIS SYSTEM
            </div>

            <div class="dashboard-subtitle">
                Security Operations Center • Behavioral Analysis •
                Risk Assessment • AI Security Intelligence
            </div>

        </div>
        """,
        unsafe_allow_html=True
    )


    if master_df.empty:

        st.warning(
            "No security data found in source_data folder."
        )

        st.stop()


    # ========================================================
    # FILTER BAR — HORIZONTAL
    # ========================================================

    st.markdown(
        '<div class="section-title">🔎 SECURITY FILTERS</div>',
        unsafe_allow_html=True
    )


    f1, f2, f3, f4 = st.columns(
        [1.2, 1.2, 1.4, 2.2]
    )


    with f1:

        selected_risks = st.multiselect(
            "Risk Level",
            RISK_LEVELS,
            default=RISK_LEVELS
        )


    with f2:

        min_score = st.slider(
            "Minimum Risk Score",
            0,
            100,
            0
        )


    with f3:

        available_threats = sorted(
            master_df["_threat_classification"]
            .dropna()
            .astype(str)
            .unique()
            .tolist()
        )

        threat_filter = st.multiselect(
            "Threat Classification",
            available_threats
        )


    with f4:

        search_process = st.text_input(
            "Search Process",
            placeholder="e.g. unknown_service.exe"
        )


    # --------------------------------------------------------
    # FILTER DATA
    # --------------------------------------------------------

    filtered_df = master_df.copy()


    if selected_risks:

        filtered_df = filtered_df[
            filtered_df["_risk_original"].isin(
                selected_risks
            )
        ]

    else:

        filtered_df = filtered_df.iloc[0:0]


    filtered_df = filtered_df[
        filtered_df["_risk_score"] >= min_score
    ]


    if threat_filter:

        filtered_df = filtered_df[
            filtered_df["_threat_classification"].isin(
                threat_filter
            )
        ]


    if search_process:

        filtered_df = filtered_df[
            filtered_df["_process"]
            .str.contains(
                search_process,
                case=False,
                na=False
            )
        ]


    # ========================================================
    # KPI ROW — HORIZONTAL
    # ========================================================

    total_events = len(filtered_df)

    critical_events = int(
        (filtered_df["_risk_original"] == "CRITICAL").sum()
    )

    high_events = int(
        (filtered_df["_risk_original"] == "HIGH").sum()
    )

    avg_score = (
        filtered_df["_risk_score"].mean()
        if not filtered_df.empty
        else 0
    )

    suspicious_events = (
        int((filtered_df["_risk_score"] >= 70).sum())
        if not filtered_df.empty
        else 0
    )


    st.markdown(
        '<div class="section-title">📊 SECURITY OVERVIEW</div>',
        unsafe_allow_html=True
    )


    k1, k2, k3, k4, k5 = st.columns(5)


    with k1:

        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Total Events</div>
                <div class="kpi-value">{total_events}</div>
            </div>
            """,
            unsafe_allow_html=True
        )


    with k2:

        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Critical Events</div>
                <div class="kpi-value"
                     style="color:{risk_color("CRITICAL")};">
                     {critical_events}
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )


    with k3:

        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">High Events</div>
                <div class="kpi-value"
                     style="color:{risk_color("HIGH")};">
                     {high_events}
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )


    with k4:

        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Average Risk Score</div>
                <div class="kpi-value">
                    {avg_score:.1f}
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )


    with k5:

        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Suspicious Events</div>
                <div class="kpi-value"
                     style="color:#f97316;">
                     {suspicious_events}
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )


    st.markdown("<br>", unsafe_allow_html=True)


    # ========================================================
    # CHART ROW 1 — HORIZONTAL
    # ========================================================

    chart1, chart2 = st.columns(2)


    # --------------------------------------------------------
    # RISK DISTRIBUTION
    # --------------------------------------------------------

    with chart1:

        st.markdown(
            '<div class="section-title">🎯 RISK DISTRIBUTION</div>',
            unsafe_allow_html=True
        )


        risk_counts = (
            filtered_df["_risk_original"]
            .value_counts()
            .reindex(RISK_LEVELS)
            .fillna(0)
            .reset_index()
        )

        risk_counts.columns = [
            "Risk Level",
            "Count"
        ]


        fig = px.pie(
            risk_counts,
            names="Risk Level",
            values="Count",
            hole=0.55
        )


        fig.update_traces(
            marker=dict(
                colors=[
                    risk_color(x)
                    for x in risk_counts["Risk Level"]
                ]
            ),
            textinfo="label+percent"
        )


        fig.update_layout(
            height=370,
            margin=dict(
                l=10,
                r=10,
                t=20,
                b=10
            ),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#cbd5e1"),
            showlegend=True
        )


        st.plotly_chart(
            fig,
            use_container_width=True
        )


    # --------------------------------------------------------
    # RISK SCORE TREND
    # --------------------------------------------------------

    with chart2:

        st.markdown(
            '<div class="section-title">📈 RISK SCORE TREND</div>',
            unsafe_allow_html=True
        )


        trend_df = filtered_df.copy()

        if "event_id" in trend_df.columns:

            trend_df = trend_df.reset_index(drop=True)

        else:

            trend_df = trend_df.reset_index()


        trend_df["Event"] = range(
            1,
            len(trend_df) + 1
        )


        fig2 = px.line(
            trend_df,
            x="Event",
            y="_risk_score",
            markers=True
        )


        fig2.update_traces(
            line=dict(width=3),
            marker=dict(size=7)
        )


        fig2.update_layout(
            height=370,
            margin=dict(
                l=10,
                r=10,
                t=20,
                b=10
            ),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#cbd5e1"),
            xaxis_title="Event Sequence",
            yaxis_title="Risk Score"
        )


        st.plotly_chart(
            fig2,
            use_container_width=True
        )


    # ========================================================
    # CHART ROW 2 — HORIZONTAL
    # ========================================================

    chart3, chart4 = st.columns(2)


    # --------------------------------------------------------
    # EVENTS BY RISK
    # --------------------------------------------------------

    with chart3:

        st.markdown(
            '<div class="section-title">📊 EVENTS BY RISK SEVERITY</div>',
            unsafe_allow_html=True
        )


        severity_df = (
            filtered_df["_risk_original"]
            .value_counts()
            .reindex(RISK_LEVELS)
            .fillna(0)
            .reset_index()
        )

        severity_df.columns = [
            "Risk Level",
            "Events"
        ]


        fig3 = px.bar(
            severity_df,
            x="Risk Level",
            y="Events",
            text="Events"
        )


        fig3.update_traces(
            marker_color=[
                risk_color(x)
                for x in severity_df["Risk Level"]
            ]
        )


        fig3.update_layout(
            height=350,
            margin=dict(
                l=10,
                r=10,
                t=20,
                b=10
            ),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#cbd5e1")
        )


        st.plotly_chart(
            fig3,
            use_container_width=True
        )


    # --------------------------------------------------------
    # THREAT CLASSIFICATION
    # --------------------------------------------------------

    with chart4:

        st.markdown(
            '<div class="section-title">🚨 THREAT CLASSIFICATION</div>',
            unsafe_allow_html=True
        )


        threat_df = (
            filtered_df["_threat_classification"]
            .value_counts()
            .reset_index()
        )

        threat_df.columns = [
            "Classification",
            "Count"
        ]


        fig4 = px.bar(
            threat_df,
            x="Count",
            y="Classification",
            orientation="h",
            text="Count"
        )


        fig4.update_layout(
            height=350,
            margin=dict(
                l=10,
                r=10,
                t=20,
                b=10
            ),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#cbd5e1")
        )


        st.plotly_chart(
            fig4,
            use_container_width=True
        )


    # ========================================================
    # TOP PROCESSES — FULL WIDTH
    # ========================================================

    st.markdown(
        '<div class="section-title">💻 TOP SUSPICIOUS PROCESSES</div>',
        unsafe_allow_html=True
    )


    process_df = (
        filtered_df[
            filtered_df["_risk_score"] >= 50
        ]["_process"]
        .value_counts()
        .head(10)
        .reset_index()
    )


    if not process_df.empty:

        process_df.columns = [
            "Process",
            "Count"
        ]


        fig5 = px.bar(
            process_df,
            x="Count",
            y="Process",
            orientation="h",
            text="Count"
        )


        fig5.update_layout(
            height=350,
            margin=dict(
                l=10,
                r=10,
                t=20,
                b=10
            ),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#cbd5e1")
        )


        st.plotly_chart(
            fig5,
            use_container_width=True
        )

    else:

        st.info(
            "No suspicious processes match the current filters."
        )


    # ========================================================
    # INVESTIGATION QUEUE — FULL WIDTH
    # ========================================================

    st.markdown(
        '<div class="section-title">🔍 INVESTIGATION QUEUE</div>',
        unsafe_allow_html=True
    )


    investigation_df = filtered_df[
        filtered_df["_risk_score"] >= 70
    ].copy()


    if investigation_df.empty:

        st.success(
            "No high-priority events match the current filters."
        )

    else:

        display_columns = []

        for col in [
            "_event_id",
            "_process",
            "_risk_original",
            "_risk_score",
            "_threat_classification"
        ]:

            if col in investigation_df.columns:
                display_columns.append(col)


        table_df = investigation_df[
            display_columns
        ].copy()


        table_df.columns = [
            {
                "_event_id": "Event ID",
                "_process": "Process",
                "_risk_original": "Risk Level",
                "_risk_score": "Risk Score",
                "_threat_classification": "Threat Classification"
            }.get(col, col)
            for col in table_df.columns
        ]


        st.dataframe(
            table_df,
            use_container_width=True,
            hide_index=True
        )


# ============================================================
# COLOR CONTROL PAGE
# ============================================================

elif page == "Color Control":

    st.markdown(
        """
        <div class="dashboard-header">

            <div class="dashboard-title">
                🎨 COLOR CONTROL
            </div>

            <div class="dashboard-subtitle">
                Customize dashboard visualization without
                changing security results.
            </div>

        </div>
        """,
        unsafe_allow_html=True
    )


    st.info(
        "Important: Changing colors does NOT change risk level, "
        "risk score, detection results, or database values."
    )


    for level in RISK_LEVELS:

        c1, c2, c3 = st.columns(
            [1, 2, 3]
        )


        with c1:

            st.markdown(
                f"### {RISK_ICONS[level]} {level}"
            )


        with c2:

            st.color_picker(
                "Color",
                st.session_state.risk_colors[level],
                key=f"page_color_{level}"
            )


        with c3:

            st.markdown(
                risk_badge(level),
                unsafe_allow_html=True
            )


    st.divider()

    st.markdown(
        "### Current Risk Color Configuration"
    )

    color_table = pd.DataFrame({
        "Risk Level": RISK_LEVELS,
        "Color": [
            st.session_state.risk_colors[x]
            for x in RISK_LEVELS
        ]
    })

    st.dataframe(
        color_table,
        use_container_width=True,
        hide_index=True
    )


# ============================================================
# MITIGATION PAGE
# ============================================================

elif page == "Mitigation":

    st.markdown(
        """
        <div class="dashboard-header">

            <div class="dashboard-title">
                🛠️ MITIGATION & RECOMMENDED ACTIONS
            </div>

            <div class="dashboard-subtitle">
                Recommended analyst response according to
                detected risk severity.
            </div>

        </div>
        """,
        unsafe_allow_html=True
    )


    mitigation_data = {

        "MINIMAL": [
            "Continue normal monitoring.",
            "Keep endpoint security controls active.",
            "Record the event for historical analysis."
        ],

        "LOW": [
            "Review event context and process origin.",
            "Monitor the endpoint for repeated behavior.",
            "Check recent activity if necessary."
        ],

        "MEDIUM": [
            "Investigate process origin.",
            "Review parent/child process relationships.",
            "Check network connections.",
            "Review authentication and system logs.",
            "Run endpoint security scan."
        ],

        "HIGH": [
            "Start immediate investigation.",
            "Review complete process tree.",
            "Inspect network connections.",
            "Check persistence mechanisms.",
            "Review relevant security logs.",
            "Consider endpoint isolation according to organizational policy."
        ],

        "CRITICAL": [
            "Prioritize immediate investigation.",
            "Isolate the endpoint if appropriate.",
            "Preserve logs and relevant evidence.",
            "Analyze execution chain and persistence.",
            "Inspect network activity.",
            "Escalate to incident response team."
        ]
    }


    for level in RISK_LEVELS:

        st.markdown(
            f"""
            <div class="info-box">

                <h3 style="color:{risk_color(level)};">
                    {RISK_ICONS[level]} {level}
                </h3>

                <ul>
                    {"".join(
                        f"<li>{item}</li>"
                        for item in mitigation_data[level]
                    )}
                </ul>

            </div>
            """,
            unsafe_allow_html=True
        )


    st.warning(
        "These are recommended analyst actions. "
        "The system does not automatically isolate devices "
        "or perform destructive actions."
    )


# ============================================================
# USE CASES PAGE
# ============================================================

elif page == "Use Cases":

    st.markdown(
        """
        <div class="dashboard-header">

            <div class="dashboard-title">
                🎯 SYSTEM USE CASES
            </div>

            <div class="dashboard-subtitle">
                Where and how the Zero-Day Attack Detection
                System can be used.
            </div>

        </div>
        """,
        unsafe_allow_html=True
    )


    use_cases = [

        (
            "🏢 Enterprise Endpoint Monitoring",
            "Monitor employee computers and servers for "
            "unusual process behavior and suspicious activity."
        ),

        (
            "🖥️ Server Monitoring",
            "Analyze server events and identify processes "
            "that behave differently from expected patterns."
        ),

        (
            "🚨 SOC Operations",
            "Provide security analysts with centralized "
            "risk information and investigation queues."
        ),

        (
            "🔎 Threat Hunting",
            "Help analysts search suspicious processes, "
            "risk scores and behavioral indicators."
        ),

        (
            "🧪 Incident Investigation",
            "Support investigation of potentially unknown "
            "or suspicious threat behavior."
        ),

        (
            "🎓 Cybersecurity Training",
            "Demonstrate anomaly detection, risk assessment "
            "and SOC-style security monitoring."
        )
    ]


    for title, description in use_cases:

        st.markdown(
            f"""
            <div class="info-box">

                <h3 style="color:#67e8f9;">
                    {title}
                </h3>

                <p style="color:#cbd5e1;">
                    {description}
                </p>

            </div>
            """,
            unsafe_allow_html=True
        )


# ============================================================
# EVENT LOG PAGE
# ============================================================

elif page == "Event Log":

    st.markdown(
        """
        <div class="dashboard-header">

            <div class="dashboard-title">
                📋 EVENT LOG
            </div>

            <div class="dashboard-subtitle">
                Complete security event dataset.
            </div>

        </div>
        """,
        unsafe_allow_html=True
    )


    if master_df.empty:

        st.warning("No event data available.")

    else:

        st.dataframe(
            master_df,
            use_container_width=True,
            hide_index=True
        )


# ============================================================
# THREAT HUNTING PAGE
# ============================================================

elif page == "Threat Hunting":

    st.markdown(
        """
        <div class="dashboard-header">

            <div class="dashboard-title">
                🔎 THREAT HUNTING
            </div>

            <div class="dashboard-subtitle">
                Search and investigate potentially suspicious behavior.
            </div>

        </div>
        """,
        unsafe_allow_html=True
    )


    if master_df.empty:

        st.warning("No threat hunting data available.")

    else:

        q1, q2, q3 = st.columns(3)


        with q1:

            hunt_process = st.text_input(
                "Process Name",
                placeholder="unknown_service.exe"
            )


        with q2:

            hunt_min_score = st.number_input(
                "Minimum Risk Score",
                min_value=0,
                max_value=100,
                value=50
            )


        with q3:

            hunt_risk = st.multiselect(
                "Risk Levels",
                RISK_LEVELS,
                default=["HIGH", "CRITICAL"]
            )


        hunt_df = master_df.copy()


        hunt_df = hunt_df[
            hunt_df["_risk_score"] >= hunt_min_score
        ]


        if hunt_risk:

            hunt_df = hunt_df[
                hunt_df["_risk_original"].isin(hunt_risk)
            ]


        if hunt_process:

            hunt_df = hunt_df[
                hunt_df["_process"]
                .str.contains(
                    hunt_process,
                    case=False,
                    na=False
                )
            ]


        st.markdown(
            f"### 🔍 {len(hunt_df)} Matching Events"
        )


        st.dataframe(
            hunt_df,
            use_container_width=True,
            hide_index=True
        )


# ============================================================
# AI INTEL PAGE
# ============================================================

elif page == "AI Intel":

    st.markdown(
        """
        <div class="dashboard-header">

            <div class="dashboard-title">
                🤖 AI SECURITY INTELLIGENCE
            </div>

            <div class="dashboard-subtitle">
                AI-generated security analysis for detected events.
            </div>

        </div>
        """,
        unsafe_allow_html=True
    )


    if ai_df.empty:

        st.warning(
            "AI analysis file was not found or contains no data."
        )

    else:

        if "ai_security_report" in ai_df.columns:

            for _, row in ai_df.iterrows():

                event_id = row.get(
                    "event_id",
                    "Unknown"
                )

                report = row.get(
                    "ai_security_report",
                    "No report available."
                )


                with st.expander(
                    f"🤖 Event {event_id}"
                ):

                    st.write(report)

        else:

            st.dataframe(
                ai_df,
                use_container_width=True
            )


# ============================================================
# SYSTEM PAGE
# ============================================================

elif page == "System":

    st.markdown(
        """
        <div class="dashboard-header">

            <div class="dashboard-title">
                ⚙️ SYSTEM STATUS
            </div>

            <div class="dashboard-subtitle">
                Data pipeline and system information.
            </div>

        </div>
        """,
        unsafe_allow_html=True
    )


    files_status = pd.DataFrame({

        "Pipeline File": [
            "security_events.csv",
            "detected_events.csv",
            "anomaly_results.csv",
            "final_risk_results.csv",
            "security_analysis.csv",
            "ai_analysis.csv"
        ],

        "Status": [
            "AVAILABLE" if SECURITY_EVENTS.exists() else "MISSING",
            "AVAILABLE" if DETECTED_EVENTS.exists() else "MISSING",
            "AVAILABLE" if ANOMALY_RESULTS.exists() else "MISSING",
            "AVAILABLE" if FINAL_RISK.exists() else "MISSING",
            "AVAILABLE" if SECURITY_ANALYSIS.exists() else "MISSING",
            "AVAILABLE" if AI_ANALYSIS.exists() else "MISSING"
        ]
    })


    st.dataframe(
        files_status,
        use_container_width=True,
        hide_index=True
    )


    st.markdown("### 📊 Dataset Summary")


    if not master_df.empty:

        summary_col1, summary_col2, summary_col3 = st.columns(3)


        with summary_col1:

            st.metric(
                "Total Records",
                len(master_df)
            )


        with summary_col2:

            st.metric(
                "Average Risk Score",
                f"{master_df['_risk_score'].mean():.2f}"
            )


        with summary_col3:

            st.metric(
                "Critical Records",
                safe_count("CRITICAL")
            )


# ============================================================
# FOOTER
# ============================================================

st.markdown(
    """
    <div class="footer">
        Zero-Day Attack Detection & Analysis System
        • Behavioral Security Monitoring
        • Risk Assessment
        • AI Security Intelligence
    </div>
    """,
    unsafe_allow_html=True
)