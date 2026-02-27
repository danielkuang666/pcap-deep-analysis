"""Shared Excel styles and helper functions for pcap-deep-analysis reports."""

from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

# --- Color Fills ---
HEADER_FILL = PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
GREEN_FILL = PatternFill(start_color="C6EFCE", end_color="C6EFCE", fill_type="solid")
YELLOW_FILL = PatternFill(start_color="FFEB9C", end_color="FFEB9C", fill_type="solid")
RED_FILL = PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid")
ORANGE_FILL = PatternFill(start_color="FCE4D6", end_color="FCE4D6", fill_type="solid")
GRAY_FILL = PatternFill(start_color="D9D9D9", end_color="D9D9D9", fill_type="solid")
LIGHT_BLUE_FILL = PatternFill(start_color="DAEEF3", end_color="DAEEF3", fill_type="solid")
LIGHT_GREEN_FILL = PatternFill(start_color="E2EFDA", end_color="E2EFDA", fill_type="solid")
CONFIRMED_FILL = PatternFill(start_color="00B050", end_color="00B050", fill_type="solid")

# --- Fonts ---
HEADER_FONT = Font(bold=True, color="FFFFFF", size=11)
TITLE_FONT = Font(bold=True, size=14)
SUBTITLE_FONT = Font(bold=True, size=11)
SECTION_FONT = Font(bold=True, size=13)
BOLD_FONT = Font(bold=True, size=10)
RED_BOLD_FONT = Font(bold=True, size=11, color="C00000")
GREEN_BOLD_FONT = Font(bold=True, size=11, color="006100")
ITALIC_GRAY_FONT = Font(italic=True, size=10, color="666666")

# --- Phase Header Fonts ---
PHASE_RED_FONT = Font(bold=True, size=12, color="C00000")
PHASE_BLUE_FONT = Font(bold=True, size=12, color="4472C4")
PHASE_GREEN_FONT = Font(bold=True, size=12, color="006100")

# --- Borders & Alignment ---
THIN_BORDER = Border(
    left=Side(style='thin'), right=Side(style='thin'),
    top=Side(style='thin'), bottom=Side(style='thin')
)
WRAP_ALIGN = Alignment(wrap_text=True, vertical='center')
CENTER_WRAP = Alignment(horizontal='center', vertical='center', wrap_text=True)

# --- Status -> Fill mapping ---
STATUS_FILLS = {
    "PASS": GREEN_FILL,
    "OK": GREEN_FILL,
    "FIXED": GREEN_FILL,
    "DONE": GREEN_FILL,
    "CONFIRMED": CONFIRMED_FILL,
    "FAIL": RED_FILL,
    "BLOCKED": RED_FILL,
    "MISSING": RED_FILL,
    "WARN": YELLOW_FILL,
    "INFO": ORANGE_FILL,
}

STATUS_FONTS = {
    "CONFIRMED": Font(bold=True, color="FFFFFF"),
    "MISSING": Font(bold=True, color="C00000"),
}

# --- Rcode -> Name mapping ---
RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def style_header(ws, row, col_count):
    """Apply header styling to a row."""
    for col in range(1, col_count + 1):
        cell = ws.cell(row=row, column=col)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = CENTER_WRAP
        cell.border = THIN_BORDER


def style_data_rows(ws, start_row, end_row, col_count):
    """Apply borders and wrap alignment to data rows."""
    for row in range(start_row, end_row + 1):
        for col in range(1, col_count + 1):
            cell = ws.cell(row=row, column=col)
            cell.border = THIN_BORDER
            cell.alignment = WRAP_ALIGN


def auto_width(ws, col_count, min_w=12, max_w=50):
    """Auto-adjust column widths based on content."""
    for col in range(1, col_count + 1):
        max_len = min_w
        for row in ws.iter_rows(min_col=col, max_col=col, values_only=False):
            for cell in row:
                if cell.value:
                    max_len = max(max_len, min(len(str(cell.value)) + 2, max_w))
        ws.column_dimensions[get_column_letter(col)].width = max_len


def set_col_widths(ws, widths):
    """Set column widths from a dict or list. Dict: {'A': 20, 'B': 40}. List: [20, 40, ...]."""
    if isinstance(widths, dict):
        for col_letter, width in widths.items():
            ws.column_dimensions[col_letter].width = width
    elif isinstance(widths, list):
        for i, width in enumerate(widths):
            ws.column_dimensions[get_column_letter(i + 1)].width = width


def write_section_header(ws, row, text, col_span, font=SECTION_FONT):
    """Write a merged section header row."""
    ws.cell(row=row, column=1, value=text).font = font
    if col_span > 1:
        end_col = get_column_letter(col_span)
        ws.merge_cells(f'A{row}:{end_col}{row}')
    return row + 1


def write_table(ws, start_row, headers, data_rows, col_widths=None):
    """Write a complete table with headers and data. Returns the next available row."""
    # Headers
    for c, h in enumerate(headers, 1):
        ws.cell(row=start_row, column=c, value=h)
    style_header(ws, start_row, len(headers))

    # Data
    for i, row_data in enumerate(data_rows, start=start_row + 1):
        for c, val in enumerate(row_data, 1):
            ws.cell(row=i, column=c, value=val)
    end_row = start_row + len(data_rows)
    if data_rows:
        style_data_rows(ws, start_row + 1, end_row, len(headers))

    if col_widths:
        set_col_widths(ws, col_widths)

    return end_row + 2  # Leave a blank row


def apply_status_color(cell, status_text=None):
    """Apply color based on status text. If status_text is None, uses cell.value."""
    status = str(status_text or cell.value or "").upper()
    for key, fill in STATUS_FILLS.items():
        if key in status:
            cell.fill = fill
            if key in STATUS_FONTS:
                cell.font = STATUS_FONTS[key]
            return
    # Check for negative indicators in the value text
    val = str(cell.value or "")
    if "NOT QUERIED" in val or "NEVER" in val or "NONE" in val:
        cell.fill = RED_FILL
        cell.font = Font(bold=True, color="C00000")
    elif "SERVFAIL" in val:
        cell.fill = RED_FILL
    elif "no A record" in val or "NO A RECORD" in val or "0 answers" in val:
        cell.fill = YELLOW_FILL


def apply_dns_color(cell, rcode, answer_count):
    """Apply color based on DNS response code and answer count."""
    if rcode == 0 and answer_count > 0:
        cell.fill = GREEN_FILL
    elif rcode == 0 and answer_count == 0:
        cell.fill = YELLOW_FILL
    elif rcode in (2, 3, 5):
        cell.fill = RED_FILL
    else:
        cell.fill = ORANGE_FILL


def apply_service_color(cell, service_name):
    """Apply color based on service category."""
    svc = str(service_name or "").upper()
    if "TUTK" in svc or "STUN" in svc or "P2P" in svc:
        cell.fill = LIGHT_BLUE_FILL
    elif "PUSH" in svc or "NOTIFICATION" in svc:
        cell.fill = LIGHT_GREEN_FILL
    elif "CHINA" in str(cell.value or "").upper() or "ALIYUN" in str(cell.value or "").upper():
        cell.fill = ORANGE_FILL
