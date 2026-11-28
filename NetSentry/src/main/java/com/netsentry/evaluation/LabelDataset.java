package com.netsentry.evaluation;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import com.netsentry.ingestion.FlowParser;
import com.netsentry.util.IpValidator;

/** Loads source-host labels from a CSV with srcIp,label columns. */
public final class LabelDataset {

    private LabelDataset() {
    }

    public static Map<String, Boolean> read(Path path) throws IOException {
        if (!Files.isRegularFile(path)) throw new IOException("Label file does not exist or is not a regular file");
        if (Files.size(path) > FlowParser.MAX_FILE_BYTES) throw new IOException("Label file exceeds the 10 MiB limit");
        List<String> lines = Files.readAllLines(path);
        if (lines.isEmpty()) throw new IOException("Label file is empty");
        if (lines.size() > FlowParser.MAX_RECORDS + 1) throw new IOException("Label file exceeds the 500,000-host limit");
        String[] header = lines.get(0).replaceFirst("^\\uFEFF", "").split(",", -1);
        int ipColumn = -1, labelColumn = -1;
        for (int i = 0; i < header.length; i++) {
            String h = header[i].trim().toLowerCase(Locale.ROOT);
            if (h.equals("srcip")) ipColumn = i;
            if (h.equals("label")) labelColumn = i;
        }
        if (ipColumn < 0 || labelColumn < 0) throw new IOException("Label CSV must have srcIp,label columns");
        Map<String, Boolean> labels = new LinkedHashMap<>();
        for (int lineNo = 1; lineNo < lines.size(); lineNo++) {
            String line = lines.get(lineNo).trim();
            if (line.isEmpty()) continue;
            String[] cells = line.split(",", -1);
            if (cells.length != header.length) throw new IOException("Invalid label row at line " + (lineNo + 1));
            String ip = cells[ipColumn].trim();
            String label = cells[labelColumn].trim().toUpperCase(Locale.ROOT);
            String canonicalIp = IpValidator.canonicalize(ip);
            if (canonicalIp == null) throw new IOException("Invalid srcIp at line " + (lineNo + 1));
            boolean suspicious;
            if (label.equals("SUSPICIOUS")) suspicious = true;
            else if (label.equals("NORMAL")) suspicious = false;
            else throw new IOException("Label at line " + (lineNo + 1) + " must be SUSPICIOUS or NORMAL");
            if (labels.putIfAbsent(canonicalIp, suspicious) != null) throw new IOException("Duplicate srcIp in labels: " + canonicalIp);
        }
        if (labels.isEmpty()) throw new IOException("Label file contains no labelled hosts");
        return labels;
    }
}
