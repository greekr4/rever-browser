/**
 * 민원 온라인 신청
 * 2014.08.27  전산정보과  최초 작성
 * 2019.06.25  전산정보과  입력 내용 확인 단계 추가
 */

/* ------------------------------------------------ 1단계 약관 동의 */

function fn_agreeAll(checked) {
	$("#agreeYn1").prop("checked", checked);
	$("#agreeYn2").prop("checked", checked);
}

function fn_agreeOne() {
	$("#agreeAll").prop("checked", $("#agreeYn1").prop("checked") && $("#agreeYn2").prop("checked"));
}

function fn_next() {
	if (!$("#agreeYn1").prop("checked")) {
		alert("이용 약관에 동의해 주십시오.");
		$("#agreeYn1").focus();
		return;
	}
	if (!$("#agreeYn2").prop("checked")) {
		alert("개인정보 수집과 이용에 동의해 주십시오.");
		$("#agreeYn2").focus();
		return;
	}
	var frm = document.agreeForm;
	frm.action = "/minwon/applyForm.do";
	frm.submit();
}

/* ------------------------------------------------ 2단계 신청서 작성 */

function fn_count(area) {
	$("#cnLen").text(area.value.length);
}

function fn_showStep(no) {
	$("#stepInput").prop("hidden", no !== 2);
	$("#stepConfirm").prop("hidden", no !== 3);
	$(".steps li").each(function (i) {
		$(this).toggleClass("on", i + 1 === no);
	});
	window.scrollTo(0, 0);
}

/* 서버에서 입력값을 검사한다 */
function fn_check() {
	var frm = document.applyForm;
	fn_ajax("/minwon/checkApply.do", $(frm).serialize(), function (data) {
		$(".err").text("");
		if (data.resultCode !== "SUCCESS") {
			$.each(data.errors, function (i, err) {
				$("#err_" + err.field).text(err.message);
			});
			$("#" + data.errors[0].field).focus();
			return;
		}
		fn_confirmTable(frm, data);
		fn_showStep(3);
	});
}

function fn_confirmTable(frm, data) {
	var rows = [
		["신청인", frm.applcntNm.value],
		["휴대전화", frm.mbtlnum.value],
		["전자우편", frm.emailAdres.value || "입력하지 않음"],
		["주소", "(" + frm.zip.value + ") " + frm.adres.value + " " + frm.detailAdres.value],
		["결과 수령 방법", frm.rceptMthd.value],
		["신청 내용", frm.cn.value],
		["담당 부서", data.deptNm],
		["수수료", data.fee > 0 ? fn_comma(data.fee) + "원" : "무료"],
		["처리 예정일", data.prcsPrearngeDe]
	];
	var html = [];
	$.each(rows, function (i, row) {
		html.push('<tr><th scope="row">' + row[0] + "</th><td>" + fn_escape(row[1]).replace(/\n/g, "<br>") + "</td></tr>");
	});
	$("#confirmBody").html(html.join(""));
}

/* ------------------------------------------------ 3단계 내용 확인 */

function fn_edit() {
	fn_showStep(2);
}

function fn_apply() {
	if (!confirm("이 내용으로 민원을 신청하시겠습니까?")) {
		return;
	}
	var frm = document.applyForm;
	frm.action = "/minwon/insertApply.do";
	frm.submit();
}
