/**
 * 화면 키패드
 * 2017.05.12  전산정보과  최초 작성
 */

var PAD_LENGTH = 6;

var gv_pad = null;       // 서버가 준 키패드
var gv_padInput = [];    // 누른 자리

function fn_openKeypad() {
	fn_ajax("/cmm/keypad/selectKeypad.do", { padSe: "PIN" }, function (data) {
		var html = [];
		gv_pad = data;
		$.each(data.keys, function (i, key) {
			html.push(key === "" ? "<span></span>" : '<button type="button" onclick="fn_padPress(' + i + ');">' + key + "</button>");
		});
		$("#padKeys").html(html.join(""));
		fn_padClear();
		fn_openLayer("layerKeypad");
	});
}

function fn_padPress(at) {
	if (gv_padInput.length < PAD_LENGTH) {
		gv_padInput.push(at);
	}
	fn_padDots();
}

function fn_padClear() {
	gv_padInput = [];
	fn_padDots();
}

function fn_padDots() {
	var html = [];
	for (var i = 0; i < PAD_LENGTH; i++) {
		html.push(i < gv_padInput.length ? '<i class="on"></i>' : "<i></i>");
	}
	$("#padDots").html(html.join("") + '<span class="blind">' + gv_padInput.length + "자리 입력</span>");
}

function fn_padDone() {
	if (gv_padInput.length < PAD_LENGTH) {
		alert("PIN 여섯 자리를 모두 눌러 주십시오.");
		return;
	}
	var text = gv_pad.keypadId + ":";
	$.each(gv_padInput, function (i, at) {
		text += fn_lpad(at);
	});
	document.certForm.keypadId.value = gv_pad.keypadId;
	document.certForm.encPin.value = fn_encrypt(gv_pad.encKey, text);
	$("#pinView").val("●●●●●●");
	fn_closeLayer("layerKeypad");
}

/* 키패드 키로 암호화해 16진수 문자열로 돌려준다 */
function fn_encrypt(hexKey, text) {
	var key = [], box = [], out = [], i, j = 0, k, tmp;
	for (i = 0; i < hexKey.length; i += 2) {
		key.push(parseInt(hexKey.substr(i, 2), 16));
	}
	for (i = 0; i < 256; i++) {
		box[i] = i;
	}
	for (i = 0; i < 256; i++) {
		j = (j + box[i] + key[i % key.length]) % 256;
		tmp = box[i]; box[i] = box[j]; box[j] = tmp;
	}
	i = j = 0;
	for (k = 0; k < text.length; k++) {
		i = (i + 1) % 256;
		j = (j + box[i]) % 256;
		tmp = box[i]; box[i] = box[j]; box[j] = tmp;
		tmp = text.charCodeAt(k) ^ box[(box[i] + box[j]) % 256];
		out.push((tmp < 16 ? "0" : "") + tmp.toString(16).toUpperCase());
	}
	return out.join("");
}
