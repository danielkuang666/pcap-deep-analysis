# Excel Report Generation Guide

## Dependencies

```python
pip install openpyxl
```

## Style Definitions

```python
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side

header_font = Font(bold=True, color="FFFFFF", size=11)
header_fill = PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
green_fill = PatternFill(start_color="C6EFCE", end_color="C6EFCE", fill_type="solid")   # PASS
yellow_fill = PatternFill(start_color="FFEB9C", end_color="FFEB9C", fill_type="solid")  # WARN/INFO
red_fill = PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid")     # FAIL
orange_fill = PatternFill(start_color="FCE4D6", end_color="FCE4D6", fill_type="solid")  # MEDIUM
confirmed_fill = PatternFill(start_color="00B050", end_color="00B050", fill_type="solid") # CONFIRMED (green bg, white text)
light_blue_fill = PatternFill(start_color="DAEEF3", end_color="DAEEF3", fill_type="solid") # P2P/STUN services
light_green_fill = PatternFill(start_color="E2EFDA", end_color="E2EFDA", fill_type="solid") # Push/normal services
thin_border = Border(
    left=Side(style='thin'), right=Side(style='thin'),
    top=Side(style='thin'), bottom=Side(style='thin')
)
wrap_align = Alignment(wrap_text=True, vertical='center')
```

## Helper Functions

```python
def style_header(ws, row, col_count):
    """Apply header styling to a row."""
    for col in range(1, col_count + 1):
        cell = ws.cell(row=row, column=col)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)
        cell.border = thin_border

def style_data_rows(ws, start_row, end_row, col_count):
    """Apply borders and wrap alignment to data rows."""
    for row in range(start_row, end_row + 1):
        for col in range(1, col_count + 1):
            cell = ws.cell(row=row, column=col)
            cell.border = thin_border
            cell.alignment = wrap_align

def auto_width(ws, col_count, min_w=12, max_w=50):
    """Auto-adjust column widths based on content."""
    from openpyxl.utils import get_column_letter
    for col in range(1, col_count + 1):
        max_len = min_w
        for row in ws.iter_rows(min_col=col, max_col=col, values_only=False):
            for cell in row:
                if cell.value:
                    max_len = max(max_len, min(len(str(cell.value)) + 2, max_w))
        ws.column_dimensions[get_column_letter(col)].width = max_len
```

## Sheet Templates

### Summary Sheet

```
Row 1: Title (merged, title_font)
Row 3-8: Device info key-value pairs (bold key, normal value)
Row 10: "Key Findings" section header
Row 11: Table headers: [#, Finding, Details, Status]
Row 12+: Findings with status-colored cells (PASS=green, FAIL=red, WARN=yellow, INFO=orange, CONFIRMED=green-bg-white-text)
```

### Chronological Timeline Sheet

Organize by phases with phase headers (bold, colored) between data sections:

```
Phase header: "PHASE N: Description (T+Xs ~ T+Ys)" — merged, bold, colored
  - Red (#C00000) for failure/retry phases
  - Blue (#4472C4) for connectivity check phases
  - Green (#006100) for successful phases

Columns: [Time (relative), Timestamp, Event Type, Domain/Target, DNS Rcode, Result, Interpretation]
```

### DNS Comparison Sheet (for multi-device)

```
Columns: [Domain, Category, Device-A Queried?, Device-A Result, Device-B Queried?, Device-B Result]

Color coding:
- Green: queried and resolved successfully
- Yellow: queried but no A record
- Red: NOT QUERIED (missing from device)
```

### Root Cause Analysis Sheet

Three sections:
1. **Evidence table**: [#, Evidence, Analysis] — numbered E1, E2, etc.
2. **Root cause hypotheses**: [Confidence, Root Cause, Explanation] — color by confidence
3. **Recommended actions**: [Priority, Action, Expected Outcome]

Use CONFIRMED (green bg + white text) when root cause is verified through testing.

## Output Path Convention

```
output/<model>/<model>_<ip_underscored>_analysis_report.xlsx
```

Example: `output/NVR-IC8-8/NVR-IC8-8_192.168.50.116_analysis_report.xlsx`
