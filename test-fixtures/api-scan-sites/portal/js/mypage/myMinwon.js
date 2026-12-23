/**
 * 민원 신청 내역
 * 2013.04.02  전산정보과  최초 작성
 * 2016.02.11  전산정보과  신청 취소 추가
 */

var gv_list = [];
var gv_rceptNo = "";
var gv_pageNo = 1;
var gv_state = { "접수": "s1", "처리중": "s2", "완료": "s3", "반려": "s4", "취소": "s5" };

function fn_myList(pageNo) {
	gv_pageNo = pageNo;
	document.myForm.pageIndex.value = pageNo;
	fn_ajax("/mypage/selectMyMinwonList.do", $(document.myForm).serialize(), function (data) {
		var html = [];
		gv_list = data.resultList;
		$.each(gv_list, function (i, row) {
			html.push("<tr>");
			html.push('<td data-th="접수 번호">' + row.rceptNo + "</td>");
			html.push('<td class="tit"><a href="#" onclick="fn_detail(' + i + '); return false;">' + fn_escape(row.minwonNm) + "</a></td>");
			html.push('<td data-th="담당 부서">' + fn_escape(row.deptNm) + "</td>");
			html.push('<td data-th="신청일">' + row.rceptDe + "</td>");
			html.push('<td data-th="처리 예정일">' + row.prcsPrearngeDe + "</td>");
			html.push('<td><span class="state ' + gv_state[row.sttus] + '">' + row.sttus + "</span></td>");
			html.push("</tr>");
		});
		if (html.length) {
			$("#myBody").html(html.join(""));
		} else {
			fn_emptyRow("#myBody", 6, "조회된 신청 내역이 없습니다.");
		}
		$("#totalCnt").text(fn_comma(data.paginationInfo.totalRecordCount));
		fn_paging("#paging", data.paginationInfo, "fn_myList");
	});
}

function fn_detail(at) {
	var row = gv_list[at];
	var rows = [["접수 번호", row.rceptNo], ["민원명", row.minwonNm], ["담당 부서", row.deptNm + " " + row.telno], ["신청일", row.rceptDe], ["상태", row.sttus], ["신청 내용", row.cn]];
	var html = [];
	gv_rceptNo = row.rceptNo;
	$.each(rows, function (i, one) {
		html.push('<tr><th scope="row">' + one[0] + "</th><td>" + fn_escape(one[1]).replace(/\n/g, "<br>") + "</td></tr>");
	});
	$("#detailBody").html(html.join(""));
	$("#btnCancel").prop("hidden", row.sttus !== "접수");
	fn_openLayer("layerDetail");
}

/* 신청 취소 */
function fn_cancel() {
	if (!confirm("이 민원을 취소하시겠습니까?")) {
		return;
	}
	fn_ajax("/mypage/cancelMinwon.do", { rceptNo: gv_rceptNo }, function (data) {
		alert(data.resultMsg);
		fn_closeLayer("layerDetail");
		fn_myList(gv_pageNo);
	});
}

/* 고른 민원을 한꺼번에 취소 */
function fn_cancelAll() {
	var list = [];
	$("#myBody input[name=chk]").each(function () {
		if (this.checked) {
			list.push(this.value);
		}
	});
	if (!list.length) {
		alert("취소할 민원을 선택해 주십시오.");
		return;
	}
	if (!confirm(list.length + "건을 모두 취소하시겠습니까?")) {
		return;
	}
	fn_ajax("/mypage/cancelMinwonAll.do", { rceptNos: list.join(",") }, function (data) {
		alert(data.resultMsg);
		fn_myList(1);
	});
}

$(function () {
	fn_myList(1);
});
