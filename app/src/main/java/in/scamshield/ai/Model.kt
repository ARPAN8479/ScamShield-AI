package `in`.scamshield.ai

import java.io.DataInputStream
import java.io.InputStream
import java.text.Normalizer
import java.util.zip.GZIPInputStream
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sqrt

/** The two TF-IDF spaces have independent L2 norms, as in ml/train.py. */
class ScamModel(source: InputStream) {
    private data class Weight(val idf: Float, val beta: Float)
    private val intercept: Double
    private val spaces: List<Map<String, Weight>>
    init {
        DataInputStream(GZIPInputStream(source).buffered()).use { input ->
            intercept = input.readDouble()
            spaces = List(2) {
                val count = input.readInt()
                val vocabulary = HashMap<String, Weight>(count * 2)
                repeat(count) {
                    vocabulary[input.readUTF()] = Weight(input.readFloat(), input.readFloat())
                }
                vocabulary
            }
        }
    }
    fun predict(raw: String): Double {
        val s = normalize(raw)
        val words = s.split(' ')
        var z = intercept
        for ((i, vocab) in spaces.withIndex()) {
            val counts = HashMap<String, Int>()
            fun add(f: String) {
                if (vocab.containsKey(f)) counts[f] = (counts[f] ?: 0) + 1
            }
            if (i == 0) {
                words.forEach(::add)
                for (k in 1 until words.size) add(words[k-1]+" "+words[k])
            } else {
                for (n in 3..5) for (k in 0..s.length-n) add(s.substring(k,k+n))
            }
            var norm = 0.0
            var dot = 0.0
            for ((token, count) in counts) {
                val w = vocab.getValue(token)
                val tfidf = (1 + ln(count.toDouble())) * w.idf
                norm += tfidf * tfidf
                dot += tfidf * w.beta
            }
            if (norm > 0) z += dot / sqrt(norm)
        }
        return 1 / (1 + exp(-z))
    }
}

fun normalize(s: String) = Normalizer.normalize(s.take(4096),Normalizer.Form.NFKC)
    .lowercase().replace(Regex("[^a-z0-9\u0900-\u0963\u0966-\u097f]+")," ")
    .trim().replace(Regex("[0-9]+"),"0")
