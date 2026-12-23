package identity

// baselineShortPasswords are widely published weak passwords. Many are shorter
// than any minimum, so they are also blocked once repeated or extended.
var baselineShortPasswords = []string{
	"123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111", "1234567",
	"dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein", "shadow", "master",
	"666666", "qwertyuiop", "123321", "mustang", "1234567890", "michael", "654321", "superman",
	"1qaz2wsx", "7777777", "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1", "jordan",
	"jennifer", "zxcvbnm", "asdfgh", "hunter", "buster", "soccer", "harley", "batman", "andrew",
	"tigger", "sunshine", "iloveyou", "charlie", "robert", "thomas", "hockey", "ranger", "daniel",
	"starwars", "klaster", "112233", "george", "computer", "michelle", "jessica", "pepper", "1111",
	"zxcvbn", "555555", "11111111", "131313", "freedom", "777777", "pass", "maggie", "159753",
	"aaaaaa", "ginger", "princess", "joshua", "cheese", "amanda", "summer", "love", "ashley", "nicole",
	"chelsea", "matthew", "access", "yankees", "987654321", "dallas", "austin", "thunder", "taylor",
	"matrix", "welcome", "admin", "admin123", "root", "toor", "guest", "test", "changeme", "default",
	"login", "passw0rd", "password1", "qwerty123", "123abc", "abc12345", "letmein1", "welcome1",
	"hacker", "mercedes", "nascar", "rocket", "cheese123", "hello123", "freepass", "whatever",
	"alice", "bob", "12345a", "a123456", "a123456789", "aa123456", "aa123456789", "qq123456",
	"qq123456789", "abc123456", "abc123456789", "woaini1314", "woaini520", "520520", "1314520",
	"1qaz2wsx", "qweasdzxc", "qwe123", "zxcvbnm123", "asdfghjkl", "147258369", "159357456",
	"abcd1234", "asdf1234", "123456abc",
}

// baselineRepeats are patterns people extend by typing them over and over.
var baselineRepeats = []string{
	"1234567890", "123456789", "0123456789", "0987654321", "987654321", "1234567890123",
	"abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba",
	"!@#$%^&*()", "qazwsx", "1qaz2wsx", "abcdef", "abcabc", "abcdefg", "asdfjkl;",
}

// baselineWalks are keyboard patterns; every prefix of baselineMinimumLength
// code points or more is admitted in lower, capitalized and upper case.
var baselineWalks = []string{
	"qwertyuiopasdfghjklzxcvbnm", "asdfghjklqwertyuiopzxcvbnm", "zxcvbnmasdfghjklqwertyuiop",
	"mnbvcxzasdfghjklpoiuytrewq", "poiuytrewqasdfghjklmnbvcxz", "lkjhgfdsapoiuytrewqmnbvcxz",
	"1qaz2wsx3edc4rfvtgbyhnujmik", "qazwsxedcrfvtgbyhnujmikolp", "1qaz@WSX3edc$RFV", "qazwsxedcrfvtgb",
	"qwertyuiop[]asdfghjkl;'zxcvbnm,./", "`1234567890-=qwertyuiop[]\\asdfghjkl;'zxcvbnm,./",
	"qwertzuiopasdfghjklxybnmvc", "azertyuiopqsdfghjklmwxcvbn",
	"ponmlkjihgfedcba", "onmlkjihgfedcbazyxw", "nmlkjihgfedcbazyxwvutsrq", "srqponmlkjihgfedcbazyxwvut",
}

// baselineSuffixes are what people append to a short password to reach a
// minimum length.
var baselineSuffixes = []string{
	"1234567890", "123456789", "12345678", "!!!!!!!!", "@gmail.com", "123456!@#", "@2024", "#2025", "!!!!",
}

// baselineLongPasswords are weak passwords that are already long enough.
var baselineLongPasswords = []string{
	"thisisapassword", "thisismypassword", "mypassword12345", "password1234567", "password1234567",
	"abcd123456", "abc123456", "password12345678", "password!@#$%^1", "passw0rd!@#$%^1", "changeme1234567", "temporarypassword",
	"administrator12", "administrador12", "qwertyuiop12345", "qwertyuiop!@#$%", "asdfghjkl123456",
	"ilovemywife1234", "ilovemyhusband1", "iloveyoubaby123", "iloveyousomuch1", "loveyouforever1",
	"helloworld12345", "helloworld1234!", "helloworld!@#$%", "welcometoourhome", "welcomeback1234",
	"gameover1234567", "gamemaster12345", "football1234567", "baseball1234567", "basketball12345",
	"monkey123456789", "sunshine1234567", "princess1234567", "superman1234567", "spiderman123456",
	"batman123456789", "shadow123456789", "master123456789", "freedom12345678", "whatever1234567",
	"computer1234567", "internet1234567", "minecraft123456", "fortnite1234567", "playstation1234",
	"pokemon12345678", "nintendo1234567", "samsung12345678", "google123456789", "facebook1234567",
	"twitter12345678", "youtube12345678", "instagram123456", "microsoft123456", "windows12345678",
	"android12345678", "iphone123456789", "qwerty123456789", "abc123456789012", "aaaaaaaaaaaaaaa",
	"loveyou12345678", "together1234567", "forever12345678", "beautiful123456", "butterfly123456",
	"flower123456789", "rainbow12345678", "diamond12345678", "crystal12345678", "jasmine12345678",
	"summer123456789", "winter123456789", "autumn123456789", "spring123456789", "january12345678",
	"birthday1234567", "november1234567", "december1234567", "september123456", "october12345678",
	"chocolate123456", "vanilla12345678", "pepper123456789", "coffee123456789", "banana123456789",
	"orange123456789", "yellow123456789", "purple123456789", "silver123456789", "golden123456789",
	"liverpool1234567", "arsenal12345678", "chelsea12345678", "barcelona123456", "realmadrid12345",
	"manchester12345", "yankees12345678", "dallas123456789", "ranger123456789", "mustang12345678",
	"camaro123456789", "ferrari12345678", "porsche12345678", "corvette1234567", "harley123456789",
	"jackson123456789", "thomas123456789", "taylor123456789", "bailey123456789", "anthony12345678",
	"william12345678", "richard12345678", "charles12345678", "matthew12345678", "michael12345678",
	"nicholas1234567", "alexander123456", "christopher1234", "samuel123456789", "benjamin1234567",
	"zhangsan12345678", "lisi12345678901", "wangwu123456789", "zhaoliu12345678", "xiaoming1234567",
	"a12345678912345", "woaini1314woaini", "woaini5205201314", "qq1234567891234", "520520131452012",
	"131452052013145", "aini13145205201", "asdfghjkl;'1234", "1qaz2wsx3edc4rf", "!@#$%^&*()_+|{}",
	"1234567890-=][';", "fffffffffffffff", "qwertyuiopasdf1", "abcd1234abcd123", "abcd12345678901",
	"abc123abc123abc1", "111111111111111", "000000000000000", "123123123123123", "666666666666666",
	"777777777777777", "999999999999999", "121212121212121", "520520520520520", "1314520131452013",
	"test12345678910", "testtesttesttest", "user12345678901", "guest1234567890", "root12345678901",
	"admin12345678901", "login1234567890", "pass12345678901", "default12345678", "changeme12345678",
	"password1234!@#$", "p@ssw0rd12345678", "p@ssword12345678", "secret1234567890", "private123456789",
	"secretsecret1234", "trustno1trustno1t", "letmeinletmein123", "welcome123456!@#", "hellohello12345",
	"namenamenamename", "companycompany12", "exampleexample12", "samplesample1234", "test1234!@#$5678",
}
