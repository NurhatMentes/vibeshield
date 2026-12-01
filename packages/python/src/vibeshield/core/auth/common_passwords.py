"""
Embedded list of widely used passwords and the base words they are built from.
Entries are lower-case ASCII letters and digits (diacritics folded), at least 3 characters long.

This file is the source of truth. After editing it run scripts/generate_auth_data.py, which
regenerates the TypeScript mirror; test-vectors/password.json pins the SHA-256 of the list.
"""

_WORDS = """
123 1234 12345 123456 1234567 12345678 123456789 1234567890 0123456789 987654321 87654321 7654321 654321 54321
4321 321 000 0000 00000 000000 00000000 111 1111 11111 111111 1111111 11111111 222222 333333 444444 555555
666666 777777 7777777 888888 88888888 999999 121212 123123 123321 112233 131313 232323 101010 102030 696969
6969 159753 147258 147258369 789456 789456123 456789 123654 147852 741852963 135790 246810 1357924680
1029384756 12341234 123123123 12121212 123qwe 123abc 123asd 1q2w3e 1q2w3e4r 1q2w3e4r5t 1qaz2wsx 1qazxsw2 1qaz
zaq1 zaq12wsx zaq1xsw2 qazwsx qazwsxedc qaz wsx edc q1w2e3r4 q1w2e3r4t5 q1w2e3 qwe123 qweasd qweasdzxc qwe
qwer qwert qwerty qwertyu qwertyui qwertyuiop qwertz azerty qwer1234 qwerty123 qwerty1 asd asdf asdfg asdfgh
asdfghj asdfghjk asdfghjkl asdasd asd123 zxc zxcv zxcvb zxcvbn zxcvbnm zxc123 poiuytrewq lkjhgfdsa mnbvcxz abc
abcd abcde abcdef abcdefg abcdefgh abcdefghi abcdefghij abc123 abcd1234 a1b2c3 a1b2c3d4 abcabc xyz aaa aaaa
aaaaa aaaaaa xxx zzz password passwd passw pass word pwd password1 letmein letmeout welcome admin
administrator root toor sysadmin superuser login logon guest user username test tester testing temp temporary
demo default changeme change changeit secret secure security master monkey dragon princess football baseball
basketball soccer hockey tennis golf shadow sunshine superman batman spiderman ironman pokemon pikachu
starwars startrek trustno1 iloveyou love lovely loveme loveyou hello hallo freedom whatever nothing blahblah
blah computer internet keyboard mouse laptop oracle server system access network database mysql postgres
windows linux ubuntu apple samsung android iphone google facebook twitter linkedin instagram youtube amazon
microsoft netflix charlie michael jennifer jordan jessica michelle daniel ashley thomas robert matthew joshua
andrew nicole anthony hannah amanda george william james john david richard joseph maria martin alex alexander
sophie harley hunter ranger buster tigger tiger pepper ginger cookie cheese banana orange flower peanut butter
snoopy mickey donald minnie maggie bailey buddy lucky happy smile star stars moon sun rainbow summer winter
spring autumn fall january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday mustang ferrari porsche mercedes corvette yankees
cowboys lakers eagles steelers liverpool arsenal chelsea barcelona realmadrid manchester juventus killer
fuckyou fuck fuckoff pussy sex sexy asshole biteme hottie babygirl angel angels baby jesus christ god heaven
hell devil ninja samurai wizard magic matrix phoenix thunder lightning silver golden gold diamond purple
yellow blue green black white red pink open opensesame sesame abracadabra boss manager office company work
home house money cash dollar business school student teacher family friend friends mother father mom dad
sister brother daddy mommy lover sweet sweety sweetheart honey sugar candy chocolate coffee pizza chicken
music guitar rock metal player gamer game games play minecraft fortnite roblox naruto anime zelda mario sonic
mypass mypassword newpass newpassword new old secret1 passw0rd p455w0rd pa55word qwerty12345 hello123 welcome1
admin123 root123 test123 abc12345 iloveyou1 monkey1 dragon1 master1 shadow1 sunshine1 princess1 football1
baseball1 superman1 batman1 letmein1 trustno hunter2 correcthorsebatterystaple sifre parola galatasaray
fenerbahce besiktas trabzonspor istanbul ankara izmir turkiye mustafa mehmet ahmet fatma ayse huseyin hasan
ibrahim ismail osman yusuf murat omer ramazan halil suleyman abdullah mahmut recep salih fatih kadir emre
hakan adem kemal yasar bekir musa metin serkan burak gokhan orhan ayhan cengiz kerem emir yigit eymen miran
berat furkan enes arda kaan onur baris volkan tolga ugur umut deniz ali can cem efe emine hatice zeynep elif
meryem serife sultan hanife zehra merve ozlem esra busra kubra yasemin hulya dilek sevgi songul ayten leyla
aysel sibel derya ebru tugba seda pinar asli irem ecrin defne nehir azra hiranur gul adana adiyaman
afyonkarahisar afyon agri amasya antalya artvin aydin balikesir bilecik bingol bitlis bolu burdur bursa
canakkale cankiri corum denizli diyarbakir edirne elazig erzincan erzurum eskisehir gaziantep giresun
gumushane hakkari hatay isparta mersin kars kastamonu kayseri kirklareli kirsehir kocaeli konya kutahya
malatya manisa kahramanmaras maras mardin mugla mus nevsehir nigde ordu rize sakarya samsun siirt sinop sivas
tekirdag tokat trabzon tunceli sanliurfa urfa usak van yozgat zonguldak aksaray bayburt karaman kirikkale
sirnak bartin ardahan igdir yalova karabuk kilis osmaniye duzce bursaspor ankaragucu goztepe basaksehir
konyaspor sivasspor kayserispor antalyaspor cimbom kartal karakartal kanarya aslan aslanim bordomavi fener
sifrem sifreyok sifremyok benimsifrem gizlisifre gizli merhaba askim askimsin canim canimsin bebegim seviyorum
seniseviyorum birtanem hayatim kardesim cumhuriyet ataturk turkey bismillah allah muhammed gunaydin nabersin
naber selam tamam evet hayir anne baba kizim oglum guzel tatli melek prenses kral kralice wachtwoord
motdepasse contrasena passwort kennwort losenord salasana bonjour teamo tequiero jetaime ichliebedich hola
amor geheim smith brandon samantha elizabeth christopher stephanie katherine alexandra sebastian maximilian
dominic johnson williams brown jones miller davis garcia rodriguez wilson martinez anderson taylor moore
jackson harris thompson robinson clark lewis walker young allen king wright scott hill adams nelson baker
campbell mitchell roberts carter phillips evans turner parker collins edwards stewart morris murphy cook
rogers morgan peterson cooper reed kelly howard kevin brian steven edward ronald timothy jason jeffrey ryan
jacob gary nicholas eric jonathan stephen larry justin frank benjamin gregory samuel raymond patrick jack
dennis jerry tyler aaron jose henry adam douglas nathan peter zachary kyle walter harold jeremy ethan carl
keith roger gerald christian terry sean arthur austin noah lawrence jesse joe bryan billy albert dylan bruce
willie gabriel alan juan logan wayne ralph roy eugene randy vincent russell louis philip bobby johnny bradley
mary patricia linda barbara susan margaret dorothy sarah karen nancy lisa betty helen sandra donna carol ruth
sharon laura kimberly deborah cynthia angela melissa brenda amy anna rebecca virginia kathleen pamela martha
debra carolyn christine marie janet catherine frances ann joyce diane alice julie heather teresa doris gloria
evelyn jean cheryl mildred joan judith rose janice judy christina kathy theresa beverly denise tammy irene
jane lori rachel marilyn andrea kathryn louise sara jacqueline wanda bonnie julia ruby lois tina phyllis norma
paula diana annie lillian emily robin emma olivia sophia isabella mia charlotte amelia harper ella grace chloe
victoria lily natalie zoe luna christmas halloween easter birthday holiday vacation newyear thanksgiving
valentine newyork london paris berlin tokyo california florida chicago america germany england australia
canada texas boston dallas houston miami vegas brooklyn europe france spain italy russia china japan india
brazil mexico bulldogs wildcats panthers warriors raiders packers broncos dolphins dodgers celtics patriots
manunited united giants jets bears lions tigers redsox knicks bulls helloworld world companyname ourcompany
acme acmecorp corp topsecret correcthorse correct horse battery staple example sample foobar lorem ipsum
qwerasdf asd456 zxc789 qwe456 xsw2 cde3 qwe123asd
"""

COMMON_PASSWORD_WORDS = tuple(_WORDS.split())
COMMON_PASSWORDS: frozenset[str] = frozenset(COMMON_PASSWORD_WORDS)
