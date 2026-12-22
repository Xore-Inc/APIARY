// Post-script (#4631): compares the program's own functions with those of every
// program analysed before, in a BSim database that stays on this host, and then
// adds the program to it. Asking comes first, so a program never matches itself.
//
// Recognised library code (Function ID, Go's standard library) is left out: shared
// libc code says nothing about a relation between two samples. A match is
// shared code, not a family.
//
// Arguments: database path without extension, output file, name of the program
// (its SHA-256).
//@category Analysis

import java.io.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;

import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.features.bsim.query.*;
import ghidra.features.bsim.query.description.*;
import ghidra.features.bsim.query.file.BSimH2FileDBConnectionManager;
import ghidra.features.bsim.query.file.BSimH2FileDBConnectionManager.BSimH2FileDataSource;
import ghidra.features.bsim.query.protocol.*;
import ghidra.framework.protocol.ghidra.GhidraURL;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;

public class BSimLocal extends GhidraScript {

	private static final Set<String> LIBRARY_MARKS = Set.of("Function ID Analyzer", "Go line table");
	private static final double SIMILARITY = 0.9;
	// Small functions look alike everywhere; significance grows with size. At 12
	// a Go runtime function matched a C++ constructor.
	private static final double SIGNIFICANCE = 20.0;
	private static final int MATCHES_PER_FUNCTION = 50;
	private static final int PROGRAMS_REPORTED = 20;
	private static final int FUNCTIONS_REPORTED = 20;
	private static final int MAX_FUNCTIONS = 5000;

	private List<Function> ownFunctions() {
		Set<Address> library = new HashSet<>();
		Iterator<Bookmark> marks = currentProgram.getBookmarkManager().getBookmarksIterator("Analysis");
		while (marks.hasNext()) {
			Bookmark mark = marks.next();
			if (LIBRARY_MARKS.contains(mark.getCategory())) {
				library.add(mark.getAddress());
			}
		}
		List<Function> own = new ArrayList<>();
		for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
			if (!function.isThunk() && !library.contains(function.getEntryPoint())) {
				own.add(function);
			}
		}
		return own;
	}

	private void create(FunctionDatabase database, String name) throws IOException {
		CreateDatabase command = new CreateDatabase();
		command.info = new DatabaseInformation();
		command.info.databasename = name;
		command.info.trackcallgraph = false;
		// Compares across 32 and 64 bit builds of one source.
		command.config_template = "medium_nosize";
		if (command.execute(database) == null) {
			throw new IOException(database.getLastError().message);
		}
	}

	private List<Map<String, Object>> related(FunctionDatabase database, DescriptionManager mine, String self)
			throws IOException {
		QueryNearest query = new QueryNearest();
		query.manage = mine;
		query.max = MATCHES_PER_FUNCTION;
		query.thresh = SIMILARITY;
		query.signifthresh = SIGNIFICANCE;
		ResponseNearest response = query.execute(database);
		if (response == null) {
			throw new IOException(database.getLastError().message);
		}
		Map<String, List<Map<String, Object>>> programs = new HashMap<>();
		for (SimilarityResult result : response.result) {
			Set<String> counted = new HashSet<>();
			Iterator<SimilarityNote> notes = result.iterator();
			while (notes.hasNext()) {
				SimilarityNote note = notes.next();
				FunctionDescription other = note.getFunctionDescription();
				String program = other.getExecutableRecord().getNameExec();
				if (program.equals(self) || !counted.add(program)) {
					continue; // best match per function and program only
				}
				Map<String, Object> shared = new LinkedHashMap<>();
				shared.put("addr", "0x" + Long.toHexString(result.getBase().getAddress()));
				shared.put("name", result.getBase().getFunctionName());
				shared.put("other_name", other.getFunctionName());
				shared.put("similarity", Math.round(note.getSimilarity() * 1000) / 1000.0);
				shared.put("significance", Math.round(note.getSignificance() * 10) / 10.0);
				programs.computeIfAbsent(program, p -> new ArrayList<>()).add(shared);
			}
		}
		List<Map<String, Object>> out = new ArrayList<>();
		for (Map.Entry<String, List<Map<String, Object>>> entry : programs.entrySet()) {
			List<Map<String, Object>> shared = entry.getValue();
			shared.sort(Comparator.comparingDouble(s -> -(Double) s.get("significance")));
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("sha256", entry.getKey());
			row.put("shared_functions", shared.size());
			row.put("functions", shared.subList(0, Math.min(FUNCTIONS_REPORTED, shared.size())));
			out.add(row);
		}
		out.sort(Comparator.comparing((Map<String, Object> r) -> -(Integer) r.get("shared_functions"))
				.thenComparing(r -> (String) r.get("sha256")));
		return out;
	}

	@Override
	protected void run() throws Exception {
		File path = new File(getScriptArgs()[0]);
		File output = new File(getScriptArgs()[1]);
		String name = getScriptArgs()[2];
		Map<String, Object> answer = new LinkedHashMap<>();
		List<Function> own = ownFunctions();
		answer.put("functions_compared", Math.min(own.size(), MAX_FUNCTIONS));
		answer.put("functions_left_out", Math.max(0, own.size() - MAX_FUNCTIONS));
		own = own.subList(0, Math.min(own.size(), MAX_FUNCTIONS));

		BSimServerInfo server = new BSimServerInfo(path.getAbsolutePath());
		boolean exists = new File(path.getPath() + BSimServerInfo.H2_FILE_EXTENSION).exists();
		GenSignatures signatures = null;
		try (FunctionDatabase database = BSimClientFactory.buildClient(server, false)) {
			if (!exists) {
				create(database, path.getName());
			}
			if (!database.initialize()) {
				throw new IOException(database.getLastError().message);
			}
			signatures = new GenSignatures(false);
			signatures.setVectorFactory(database.getLSHVectorFactory());
			URL project = currentProgram.getDomainFile().getLocalProjectURL(null);
			String repository = project == null ? "ghidra:/apiary" : GhidraURL.getProjectURL(project).toExternalForm();
			signatures.openProgram(currentProgram, name, null, null, repository, "/");
			signatures.scanFunctions(own.iterator(), own.size(), monitor);
			DescriptionManager mine = signatures.getDescriptionManager();
			answer.put("functions_with_a_signature", mine.numFunctions());

			QueryExeCount count = new QueryExeCount();
			ResponseExe before = count.execute(database);
			answer.put("programs_searched", before == null ? null : before.recordCount);
			List<Map<String, Object>> related =
				mine.numFunctions() == 0 ? List.of() : related(database, mine, name);
			answer.put("related_total", related.size());
			answer.put("related", related.subList(0, Math.min(PROGRAMS_REPORTED, related.size())));

			QueryExeInfo known = new QueryExeInfo();
			known.filterMd5 = currentProgram.getExecutableMD5();
			ResponseExe already = known.execute(database);
			if (mine.numFunctions() == 0) {
				answer.put("added", "no_signatures");
			}
			else if (already != null && already.recordCount > 0) {
				answer.put("added", "already_there");
			}
			else {
				InsertRequest insert = new InsertRequest();
				insert.manage = mine;
				if (insert.execute(database) == null) {
					throw new IOException(database.getLastError().message);
				}
				answer.put("added", "added");
			}
		}
		finally {
			if (signatures != null) {
				signatures.dispose();
			}
			BSimH2FileDataSource source = BSimH2FileDBConnectionManager.getDataSourceIfExists(server);
			if (source != null) {
				source.dispose();
			}
		}
		try (Writer writer = new OutputStreamWriter(new FileOutputStream(output), StandardCharsets.UTF_8)) {
			new GsonBuilder().setPrettyPrinting().serializeNulls().create().toJson(answer, writer);
		}
		println("programs searched " + answer.get("programs_searched") + ", related " + answer.get("related_total") + ", " + answer.get("added"));
	}
}
