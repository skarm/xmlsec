import java.time.Duration;
import java.util.Base64;
import org.xbill.DNS.*;

// An independent RFC 4035 validating source for the private test zone.
// The DNSKEY trust anchor comes from the test configuration, never the answer.
final class NAPTRDNSSEC {
    static RRset read(SimpleResolver resolver,Name name,int type) throws Exception {
        var query=Message.newQuery(org.xbill.DNS.Record.newRecord(name,type,DClass.IN));
        var answer=resolver.send(query);
        var sets=answer.getSectionRRsets(Section.ANSWER);
        if (sets.size()!=1) throw new IllegalStateException("answer count");
        var set=sets.get(0);
        if (!set.getName().equals(name) || set.getType()!=type || set.sigs().size()!=1 || set.rrs().size()!=1)
            throw new IllegalStateException("unexpected answer");
        return set;
    }

    public static void main(String[] args) throws Exception {
        var resolver=new SimpleResolver("127.0.0.1");
        resolver.setPort(Integer.parseInt(args[0]));
        resolver.setTimeout(Duration.ofSeconds(2));
        resolver.setEDNS(0,1232,ExtendedFlags.DO,java.util.List.of());
        var name=Name.fromString(args[1]);
        var anchor=new DNSKEYRecord(name,DClass.IN,60,257,3,8,Base64.getDecoder().decode(args[2]));
        var keys=read(resolver,name,Type.DNSKEY);
        DNSSEC.verify(keys,keys.sigs().get(0),anchor);
        var set=read(resolver,name,Type.NAPTR);
        try {
            DNSSEC.verify(set,set.sigs().get(0),(DNSKEYRecord)keys.rrs().get(0));
        } catch (DNSSEC.DNSSECException failure) {
            System.out.print("invalid "+failure.getClass().getSimpleName());
            return;
        }
        var rr=(NAPTRRecord)set.rrs().get(0);
        System.out.printf("valid %d %d %s %s %s %s",rr.getOrder(),rr.getPreference(),
                rr.getFlags(),rr.getService(),rr.getRegexp(),rr.getReplacement());
    }
}
