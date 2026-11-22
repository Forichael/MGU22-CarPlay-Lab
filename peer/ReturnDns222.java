import io.github.hypercar.net.BmwCtrlDnsRecords;
import java.net.InetAddress;
import java.util.HexFormat;
import java.util.List;
import org.xbill.DNS.Message;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.Section;

/** Feed captured UDP payloads to the unmodified 215 answer implementation. */
public final class ReturnDns222 {
    public static void main(String[] args) throws Exception {
        // Only the PTR instance and service names affect the known-answer comparison.
        BmwCtrlDnsRecords records = new BmwCtrlDnsRecords("lab", "sender", "_carplay-ctrl._tcp",
            33697, "02:00:00:00:00:01", "950.7.1", List.of(InetAddress.getLoopbackAddress()));
        for (String hex : args) {
            Message query = new Message(HexFormat.of().parseHex(hex));
            var known = query.getSection(Section.ANSWER);
            var answers = records.answers(query, false);
            int port = 0;
            for (var answer : answers) {
                for (var rr : answer.getMessage().getSection(Section.ADDITIONAL)) {
                    if (rr instanceof SRVRecord srv) port = srv.getPort();
                }
            }
            if (records.conflicts(query)) throw new IllegalStateException("Unexpected name conflict");
            System.out.printf("%d %d %s %d%n", known.isEmpty() ? 0 : known.get(0).getTTL(),
                answers.size(), !answers.isEmpty() && answers.get(0).getUnicast(), port);
        }
    }
}
