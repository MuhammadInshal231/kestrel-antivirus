# Kestrel Antivirus - Chess Theme GUI Design Specification

## Theme: Grandmaster Chess Defensive Aesthetic
The interface draws inspiration from strategic defense in chess: positioning, piece protection, and tactical vigilance.

### 1. Palette
- **Dark Squares (Sidebar & Panels)**: `#0D1117` and `#161B22`
- **Light Squares (Main Workspace & Cards)**: `#F1F5F9` and `#FFFFFF`
- **Primary Blue (Interactive / Accent)**: `#2563EB`
- **Deep Blue (Sidebar Highlight / Header)**: `#1E3A8A`
- **Light Blue (Hover / Selection / Charts)**: `#60A5FA`, `#DBEAFE`
- **Text on Dark**: `#E6EDF3`; **Text on Light**: `#0D1117`; **Muted**: `#64748B`
- **Status Indicators**:
  - Safe (`CLEAN`): `#22C55E`
  - Warning (`SUSPICIOUS`): `#F59E0B`
  - Threat (`MALICIOUS`): `#EF4444`

### 2. Chess Metaphors & Tactical Layout
- **Sidebar Piece Hierarchy**:
  - **Dashboard**: ♔ **King** (The primary objective: keep the system secure)
  - **Scan**: ♕ **Queen** (The most versatile attacker: scans any file or folder)
  - **Real-Time Protection**: ♖ **Rook** (The castle wall: continuous passive defense)
  - **Analysis / Forensics**: ♗ **Bishop** (Diagonal inspection: deep ELF/PE static analysis)
  - **Behavior Monitoring**: ♘ **Knight** (Jumping process trees: catching sudden movements)
  - **Quarantine**: ♙ **Pawn** ("Captured pieces": jailed threats neutralized safely)
  - **Logs**: **Move Notation** (The chronological match transcript: PGN style)

### 3. Verdict Nomenclature
- **CLEAN** $\rightarrow$ **"Safe"** (Board is calm)
- **SUSPICIOUS** $\rightarrow$ **"Check"** (Warning, anomalous pressure)
- **MALICIOUS** $\rightarrow$ **"Checkmate"** (Threat identified and blocked)

### 4. Visual Flourishes
- Subtle checkerboard watermark in sidebar footer and empty tables.
- Progress bar styling moves sequentially across 8 board ranks ($a1 \dots h8$).
- Rounded 10–12px card borders with drop shadows (`0 4px 12px rgba(0,0,0,0.06)`).
