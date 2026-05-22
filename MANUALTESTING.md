# Pry Manual Testing Guide

## 1. GUI Testing

Verify that Pry can start the Wails-based GUI.

```bash
# Build and run the GUI
./install.sh --gui
```

Check for:
- Glassmorphism dashboard loading.
- Real-time event feed from Sentinel/Lamprey (if connected).
- Interactive graphs for network/process activity.

## 2. CLI Testing

```bash
# Basic CLI status check
./build/pry status
```

## 3. Tool Integration

### 3.1 Sentinel Integration
1. Start `sentinel monitor`.
2. Open Pry GUI.
3. Verify that Sentinel events appear in the "Activities" tab.

### 3.2 Lamprey Integration
1. Start `lamprey stream`.
2. Open Pry GUI.
3. Verify that Lamprey events appear in the "Network" tab.

## 4. Search & Filter Testing

1. Go to the "Events" tab in the GUI.
2. Enter a filter (e.g., `process.name == "ssh"`).
3. Verify that the event list updates correctly.

## 5. Report Generation

```bash
# Generate a summary report
./build/pry report --format pdf --output analysis.pdf
```
