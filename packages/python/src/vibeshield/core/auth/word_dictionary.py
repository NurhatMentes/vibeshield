"""
Everyday English and Turkish words (diacritics folded) used to recognise JWT secrets that are
sentences rather than random data. It is deliberately small: it only has to make the common
glue of a sentence disappear so that what remains can be measured.

This file is the source of truth. After editing it run scripts/generate_auth_data.py, which
regenerates the TypeScript mirror; test-vectors/jwt-secret.json pins the SHA-256 of the list.
"""

_WORDS = """
to be or of in is it my me we us so no up do go at as an by he if am a i the and for are but not you all any
can had her was one our out day get has him his how man new now old see two way who boy did its let put say
she too use that with have this will your from they know want been good much some time very when come here
just like long make many more only over such take than them well were what year also back call came each even
find give hand high keep last left life live look made most move must name need next open part play read right
same seem show side tell turn used ways week went word work about above after again along among began begin
being below bring build carry catch cause check child class clear close could count cover cross drive early
earth every field final first force found front given going great green group hands heard heart heavy horse
house human image known large later learn least leave level light local makes means might money month never
night north notes often order other paper party peace piece place plain plant point pound power press price
quick quiet quite radio ready reach river round rules serve shall shape short shown since sleep small sound
south space speak speed spend stand start state still stood story study table taken teach thank their there
these thing think third those three today total touch train tried under until usual value voice watch water
wheel where which while whole whose woman women world would write wrong young always answer around became
become before better between change coming common course during enough family father figure follow friend
ground happen having inside island itself letter listen little living making matter mother moving myself
nation nature number object office people person picture please public rather reason record remain result
school second should simple single sister system though toward travel trying turned united wanted within
without against already another because believe brought certain complete country develop example general
himself however hundred important include interest morning nothing perhaps present problem produce program
provide question several special through thought together understand various whether gonna down lazy brown
jumps love wife kids dog cat girl haha guess ever nobody may lorem ipsum dolor sit amet consectetur adipiscing
elit hello foo bar baz qux quux corge grault garply alpha bravo charlie delta echo foxtrot golf hotel india
juliet kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu
four five six seven eight nine ten zero eleven twelve twenty thirty forty fifty thousand million secret
secrets key keys token tokens jwt json web auth authentication authorization signing sign signature verify
verification encrypt encryption decrypt hash salt pepper password passphrase phrase random string strings
character characters chars length longer strong stronger secure security safe safety private internal external
classified confidential information share ingredient company inc corp application app site website server
client backend frontend service services api rest database mongodb mysql postgres redis localhost host port
http https www com org net callback development developer production prod staging testing test tests demo
sample default placeholder dummy fake real values changed replace replaced update generate generated generator
create created paste enter insert yours mine something anything everything minimum maximum bits bit bytes byte
required require requires satisfy exactly dont using instead complex outside source code project environment
variable config configuration setting settings admin administrator user users login account session access
refresh bearer cookie openssl rand base hex uuid end rsa ssh vibeshield shield node express nest react django
flask fastapi spring rails laravel python java javascript typescript golang rust docker kubernetes cloud
amazon google microsoft github gitlab bir iki uc dort bes alti yedi sekiz dokuz on yirmi otuz kirk elli yuz
bin ocak subat mart nisan mayis haziran temmuz agustos eylul ekim kasim aralik pazartesi sali carsamba
persembe cuma cumartesi pazar bu cok gizli anahtar anahtari anahtarim anahtardir anahtaridir anahtarinizi
kimseye soyleme buraya gelecek degistir beni benim super uretimde lutfen yazin sifre sifrem parola guvenli
guclu rastgele ne mutlu turkum diyene hayatta en hakiki mursit ilimdir fendir mustafa kemal ataturk turkiye
istanbul ankara izmir bursa antalya adana icin ile ve veya ama degil evet hayir var yok gibi kadar daha sonra
once simdi bugun yarin sey hic zaman gun yil ay hafta saat ben sen biz siz onlar seni bana sana ask sevgi
seviyorum merhaba selam nasilsin tesekkur guzel iyi kotu buyuk kucuk yeni eski uzun kisa kullanici yonetici
oturum giris cikis sunucu uygulama proje sirket gelistirme deneme ornek varsayilan deger
"""

DICTIONARY_WORDS = tuple(_WORDS.split())
DICTIONARY: frozenset[str] = frozenset(DICTIONARY_WORDS)
