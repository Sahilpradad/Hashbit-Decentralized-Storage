C = {
    "bg": "#FAF8F2",         
    "panel": "#FFFFFF",      
    "border": "#E3DDD3",     
    "accent": "#4A3E3D",     
    "accent2": "#8C6D53",    
    "green": "#2E7D32",      
    "text": "#2C2A29",       
    "muted": "#7A7571",      
    "input_bg": "#F4F0E6",   
    "hover": "#EFEAE0",      
    
    # Bug fixes
    "text_main": "#2C2A29",                 
    "glass_border": "#E3DDD3", 
    "accent_success": "#2E7D32",            
    "window_bg": "#FAF8F2",
    "success": "#2E7D32"
}

STYLESHEET = f"""
/* =====================================================================
   1. GLOBAL STYLES (Applies to everything, loads your Custom Font)
   ===================================================================== */
QMainWindow, QWidget {{ 
    background-color: {C['bg']}; 
    color: {C['text']}; 
    font-family: 'Basic', 'Consolas', monospace; /* Loads Basic-Regular.ttf */
    font-size: 14px; 
}}

/* Containers & Tabs */
QTabWidget::panel {{ background: {C['panel']}; border: 1px solid {C['border']}; border-radius: 8px; padding: 10px; }}

QTabBar::tab {{ 
    background: {C['input_bg']}; 
    color: {C['muted']}; 
    padding: 10px 20px; 
    border: 1px solid {C['border']}; 
    border-bottom: none; 
    margin-right: 2px; 
    font-weight: bold; 
    text-transform: uppercase; 
    min-width: 260px; /* <--- Fixes the cutoff ---> */
    min-height: 25px;
}}

QTabBar::tab:selected {{ 
    background: {C['panel']}; 
    color: {C['accent']}; 
    border-bottom: 3px solid {C['accent2']}; 
}}

/* Inputs & Tables */
QLineEdit, QTextEdit {{ 
    background-color: {C['input_bg']}; 
    color: {C['text']}; 
    border: 1px solid {C['border']}; 
    border-radius: 4px; 
    padding: 6px 12px; 
    min-height: 25px; 
}}
QLineEdit:focus, QTextEdit:focus {{ border: 1px solid {C['accent']}; background-color: #FFFFFF; }}
QTableWidget {{ background-color: {C['panel']}; color: {C['text']}; gridline-color: {C['border']}; border: 1px solid {C['border']}; selection-background-color: {C['hover']}; selection-color: {C['text']}; }}
QHeaderView::section {{ background-color: {C['input_bg']}; color: {C['accent']}; padding: 8px; border: 1px solid {C['border']}; font-weight: bold; text-transform: uppercase; }}

/* Default Buttons */
QPushButton {{ background-color: {C['panel']}; color: {C['accent']}; border: 1px solid {C['accent']}; border-radius: 4px; padding: 10px; font-weight: bold; text-transform: uppercase; }}
QPushButton:hover {{ background-color: {C['accent']}; color: {C['bg']}; }}

/* =====================================================================
   2. SPECIFIC ELEMENT IDs (Grouped for easy design changes later)
   ===================================================================== */

QLabel#mainTitle {{
    color: {C['accent']}; 
    font-size: 24px; 
    font-weight: bold; 
    letter-spacing: 2px; 
    text-transform: uppercase;
}}

QTextEdit#logBox {{
    background-color: {C['input_bg']}; 
    color: {C['green']}; 
    border: 1px solid {C['border']};
}}

/* The Big Final Upload Button */
QPushButton#btnPrimary {{
    background-color: {C['accent2']}; 
    color: white; 
    font-weight: bold; 
    font-size: 15px;
    border: none;
}}
QPushButton#btnPrimary:hover {{ background-color: #7A5B43; }}

/* Major Action Buttons (Connect, Request, Approve, Download) */
QPushButton#btnAction {{
    color: {C['green']}; 
    border: 2px solid {C['green']};
}}
QPushButton#btnAction:hover {{ background-color: {C['green']}; color: white; }}

/* Minor/Utility Buttons (Refresh Tables, Select File) */
QPushButton#btnSecondary {{
    background-color: {C['panel']};
    color: {C['accent']};
    border: 1px dashed {C['accent']};
}}
QPushButton#btnSecondary:hover {{ background-color: {C['accent']}; color: white; }}

QLabel#fileLabel {{
    color: {C['muted']}; 
    font-style: italic;
}}
"""