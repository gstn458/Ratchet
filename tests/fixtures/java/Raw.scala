object Raw {
  val json = """{"name": "It's """"
  val a = MessageDigest.getInstance("MD5") // expect: MD5
  val empty = """"""
  val b = MessageDigest.getInstance("SHA-1") // expect: SHA-1
}
