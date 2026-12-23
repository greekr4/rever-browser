/**
 * 조직도
 * 2014.03.12  전산정보과  최초 작성
 */

/* 아래 부서를 불러와 붙인다 */
function fn_deptList(upperDeptCd, target) {
	fn_ajax("/org/selectDeptList.do", { upperDeptCd: upperDeptCd }, function (data) {
		var html = [];
		$.each(data.resultList, function (i, row) {
			if (row.childCnt > 0) {
				html.push('<li><button type="button" class="bureau" aria-expanded="false" onclick="fn_toggle(this, \'' + row.deptCd + "');\">" + fn_escape(row.deptNm) + '</button><ul id="sub_' + row.deptCd + '" hidden></ul></li>');
			} else {
				html.push('<li><button type="button" class="dept" onclick="fn_empList(this, \'' + row.deptCd + "');\">" + fn_escape(row.deptNm) + "</button></li>");
			}
		});
		$(target).html(html.join(""));
	});
}

function fn_toggle(btn, deptCd) {
	var sub = $("#sub_" + deptCd);
	var open = sub.prop("hidden");
	sub.prop("hidden", !open);
	$(btn).attr("aria-expanded", open).toggleClass("on", open);
	if (open && sub.html() === "") {
		fn_deptList(deptCd, "#sub_" + deptCd);
	}
}

/* 부서의 담당 업무 */
function fn_empList(btn, deptCd) {
	$(".dept").removeClass("on");
	$(btn).addClass("on");
	$("#deptNm").text($(btn).text());
	fn_ajax("/org/selectEmpList.do", { deptCd: deptCd }, function (data) {
		var html = [];
		$.each(data.resultList, function (i, row) {
			html.push("<tr><td>" + row.ofcpsNm + "</td><td>" + row.emplyrNm + '</td><td class="tit">' + fn_escape(row.chrgJob) + "</td><td>" + row.offmTelno + "</td></tr>");
		});
		$("#empBody").html(html.join(""));
	});
}

$(function () {
	fn_deptList("0000", "#deptTree");
});
