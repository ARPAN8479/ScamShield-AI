package `in`.scamshield.ai

import java.io.*
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Test
import org.junit.Assert.*

class EngineTest {
    companion object {
        val assets=File("src/main/assets")
        val model by lazy { ScamModel(File(assets,"model.ssm").inputStream()) }
        val intel by lazy { Intelligence(File(assets,"suffix.dat").inputStream(),
            File(assets,"domains.bin").readBytes(),File(assets,"sha256.txt").readLines().toSet()) }
        val engine by lazy { ScamShieldIntelligenceEngine(intel,model) }
    }
    @Test fun pythonParity(){
        val lines=File("../ml/parity.tsv").readLines()
        assertEquals(53,lines.size)
        lines.forEach { assertEquals(it,it.substringBefore('\t').toDouble(),model.predict(it.substringAfter('\t')),0.000001) }
    }
    @Test fun safeBank(){
        assertFalse(engine.message("Your bank account has been credited. Never share your OTP or PIN.").warn)
        assertFalse(engine.message("OTP kisi ko mat batana").warn)
        assertFalse(engine.message("Let's meet for lunch tomorrow").warn)
    }
    @Test fun english(){
        val r=engine.message("Your bank account will be suspended today. Install the attached KYC application immediately.")
        assertTrue(r.attachment && r.score>=70)
        assertTrue("unverified" in r.coverage)
    }
    @Test fun hindi(){ assertTrue(engine.message("खाता बंद हो जाएगा अभी अपना ओटीपी बताएं").warn) }
    @Test fun mixed(){assertTrue(engine.message("SBI KYC urgent hai abhi apk install karo").warn)}
    @Test fun combined(){
        val r=engine.message("Please see https://sbi-kyc.example.test/login")
        assertTrue(r.warn && r.links==1 && r.score<=99)
    }
    @Test fun noMessageTextStored(){
        val r=engine.message("Send OTP 998811 via https://example.test/path?token=PRIVATE")
        assertFalse("998811" in r.toString() || "PRIVATE" in r.toString())
    }
    @Test fun goodLinks(){
        listOf("https://www.onlinesbi.sbi/","bank.sbi","https://www.hdfcbank.com/login",
            "https://www.indiapost.gov.in/","https://example.org/").forEach{assertEquals(it,Level.LOW,engine.link(it).level)}
    }
    @Test fun brandsAndRedirects(){
        listOf("https://sbi.co.in.login.example.test","http://hdfcbamk.test/verify","https://indiaPost-refund.test/claim",
            "https://gov.in.taxes.test","https://user@evil.test/","https://bit.ly/a","https://127.0.0.1/kyc",
            "https://xn--pple-43d.test","https://раypal.test","https://[::1]/login",
            "https://10.0.0.1/%6c%6f%67%69%6e").forEach { assertTrue(it,engine.link(it).warn) }
    }
    @Test fun malformed(){
        listOf("","http://","http://host..test/","file:///a.apk","https://example.test:99999",
            "https://good.test\\@bad.test","a".repeat(5000)).forEach {assertEquals(it,Level.UNKNOWN,engine.link(it).level)}
    }
    @Test fun suffixes(){
        assertEquals("example.co.in",intel.registrable("a.example.co.in"))
        assertEquals("example.github.io",intel.registrable("demo.example.github.io"))
        assertEquals("city.kawasaki.jp",intel.registrable("a.city.kawasaki.jp"))
    }
    @Test fun listLookup(){
        val fake=Intelligence("test".byteInputStream(),digest("flagged.test".toByteArray()).copyOf(16),emptySet())
        assertTrue(fake.listed("flagged.test"))
        assertFalse(fake.listed("unflagged.test"))
        assertEquals(16,intel.hashes.size)
    }
    @Test fun safeFixture(){assertEquals(0,ArchiveGuard.inspect(File("../tests/clean.apk")).libraries)}
    @Test fun riskFixture(){
        ArchiveGuard.inspect(File("../tests/warning.apk"))
        val sms=Capabilities(setOf("android.permission.READ_SMS"),false,false,false)
        assertTrue(permissionRisk(sms,"").first<35)
        assertTrue(permissionRisk(sms.copy(permissions=sms.permissions+"android.permission.SYSTEM_ALERT_WINDOW"),"").first>=70)
    }
    @Test fun corruptAndOversize(){
        val f=File.createTempFile("invalid",".apk")
        try{
            f.writeText("not an apk")
            assertThrows(Exception::class.java){ArchiveGuard.inspect(f)}
            RandomAccessFile(f,"rw").use{it.setLength(MAX_FILE+1)}
            assertThrows(Exception::class.java){ArchiveGuard.inspect(f)}
            assertThrows(Exception::class.java){copyBounded("abc".byteInputStream(),limit=2)}
        }finally{f.delete()}
    }
    @Test fun traversalBomb(){
        listOf("../outside","payload").forEach {name->
            val f=File.createTempFile("archive",".apk")
            try {
                ZipOutputStream(f.outputStream()).use { z->
                    z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(ByteArray(12));z.closeEntry()
                    z.putNextEntry(ZipEntry(name));z.write(ByteArray(if(name=="payload") 2000000 else 1))
                }
                assertThrows(Exception::class.java){ArchiveGuard.inspect(f)}
            }finally{f.delete()}
        }
    }
    @Test fun candidateStability(){
        val m=Meta("fixture.apk",5,1)
        assertFalse(stable(m,m.copy(size=7)));assertTrue(stable(m,m))
        assertTrue(apkName("Warning.APK"));assertFalse(apkName("unfinished.apk.part"))
    }
    @Test fun permissionRevocation(){
        assertEquals(Protection.ON,protection(true,true,true))
        assertEquals(Protection.OFF,protection(false,true,true))
        assertEquals(Protection.LIMITED,protection(true,false,true))
        assertEquals(Protection.LIMITED,protection(true,true,false))
    }
}
