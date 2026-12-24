import java.security.MessageDigest

const val WEAK = "MD5"

fun use() {
    MessageDigest.getInstance(WEAK) // expect: MD5
    val doc = """MessageDigest.getInstance("SHA-1")"""
}
