package `in`.scamshield.ai

import org.robolectric.annotation.ClassName
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import java.io.FileDescriptor
import java.io.FileInputStream
import java.nio.ByteBuffer

/**
 * Test-only Android 14 compatibility bridge. The Android framework calls a libcore-only
 * DirectByteBuffer constructor on this path. Read exactly the requested range using
 * a positional JDK channel and feed it to the real Android signature digester.
 * Neither the digest nor the success/failure of the check is mocked.
 */
@Implements(className="android.util.apk.MemoryMappedFileDataSource",isInAndroidSdk=false)
class DigestSource {
    @RealObject lateinit var source:Any
    private fun field(name:String):Any = source.javaClass.getDeclaredField(name).apply{isAccessible=true}.get(source)!!
    @Implementation
    fun feedIntoDataDigester(@ClassName("android.util.apk.DataDigester") consumer:Any, offset:Long, size:Int) {
        val base=field("mFilePosition") as Long
        val fd=field("mFd") as FileDescriptor
        // Framework owns and closes this descriptor at the end of verification.
        val input=FileInputStream(fd)
        val buffer=ByteBuffer.allocate(size)
        while(buffer.hasRemaining()) require(input.channel.read(buffer,base+offset+buffer.position())>0)
        buffer.flip()
        val api=Class.forName("android.util.apk.DataDigester",true,source.javaClass.classLoader)
        api.getDeclaredMethod("consume",ByteBuffer::class.java).apply{isAccessible=true}.invoke(consumer,buffer)
    }
}
